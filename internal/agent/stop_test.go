package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ranium/internal/proto"
)

// slowManager's installation goes on until it is told to finish.
type slowManager struct {
	fakeManager
	started, finish chan struct{}
	err             chan error // the context's state at the end
}

func (m slowManager) Install(ctx context.Context, _ string, _ []string, _ io.Writer) error {
	close(m.started)
	select {
	case <-m.finish:
	case <-ctx.Done():
	}
	m.err <- ctx.Err()
	return ctx.Err()
}

// A running installation outlives the service being stopped and the token being
// revoked, and is not followed by the reboot that was asked for.
func TestInstallIsNotInterrupted(t *testing.T) {
	for _, how := range []string{"stopped", "revoked"} {
		t.Run(how, func(t *testing.T) {
			var mu sync.Mutex
			sent, revoked := false, false
			result := make(chan proto.JobResult, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case strings.HasSuffix(r.URL.Path, "/result"):
					var res proto.JobResult
					_ = json.NewDecoder(r.Body).Decode(&res)
					result <- res
					_, _ = io.WriteString(w, "{}")
				case strings.HasSuffix(r.URL.Path, "/enroll"):
					w.WriteHeader(http.StatusForbidden)
				case revoked:
					w.WriteHeader(http.StatusUnauthorized)
				case strings.HasSuffix(r.URL.Path, "/poll") && !sent:
					sent = true
					_, _ = io.WriteString(w, `{"jobs":[{"id":1,"type":"patch","params":{"mode":"all","reboot":"always"}}]}`)
				default:
					time.Sleep(10 * time.Millisecond)
					_, _ = io.WriteString(w, "{}")
				}
			}))
			defer srv.Close()
			m := slowManager{started: make(chan struct{}), finish: make(chan struct{}), err: make(chan error, 1)}
			a := New(&Config{ServerURL: srv.URL, Token: "t", EnrollToken: "e"})
			a.pm = m
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			done := make(chan struct{})
			go func() { _ = a.Run(ctx); close(done) }()
			<-m.started
			if how == "stopped" {
				stop()
			} else {
				mu.Lock()
				revoked = true
				mu.Unlock()
				for a.token() != "" {
					time.Sleep(5 * time.Millisecond)
				}
			}
			select {
			case <-done:
				t.Fatal("the agent did not wait for the installation")
			case err := <-m.err:
				t.Fatalf("the installation was interrupted: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			close(m.finish)
			res := <-result
			if res.Status != proto.StatusSucceeded || string(res.Result) != `{"reboot":false}` {
				t.Errorf("result %+v", res)
			}
			stop()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the agent did not stop")
			}
		})
	}
}

func TestQueuedInstallDoesNotStartAfterStop(t *testing.T) {
	m := slowManager{started: make(chan struct{})}
	a := &Agent{cfg: &Config{}, pm: m}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	_, _, err := a.execJob(ctx, proto.Job{Type: proto.JobPatch, Params: []byte(`{"mode":"all"}`)}, io.Discard)
	select {
	case <-m.started:
		t.Fatal("installed after the agent was stopped")
	default:
	}
	if err == nil {
		t.Fatal("reported success")
	}
}

func TestRebootWaitsForInstall(t *testing.T) {
	a := &Agent{cfg: &Config{}, pm: fakeManager{}}
	a.pkgMu.Lock()
	ready := make(chan bool, 1)
	go func() {
		_, after, err := a.execJob(context.Background(), proto.Job{Type: proto.JobReboot}, io.Discard)
		ready <- after != nil && err == nil // after is never run here
	}()
	select {
	case <-ready:
		t.Fatal("did not wait")
	case <-time.After(100 * time.Millisecond):
	}
	a.pkgMu.Unlock()
	if !<-ready {
		t.Fatal("no reboot after the installation")
	}
}
