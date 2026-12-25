package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewerRelease(t *testing.T) {
	for _, c := range []struct {
		latest, cur string
		want        bool
	}{
		{"v0.7.0", "v0.6.0", true},
		{"v0.10.0", "v0.9.3", true},
		{"v1.0.0", "v0.9.3", true},
		{"v0.6.0", "v0.6.0", false},
		{"v0.6.0", "v0.7.0", false},
		{"v0.6.0", "v0.6.0-3-gabc1234", false}, // built from later commits
		{"v0.6.0", "v0.6.0-dirty", false},
		{"v0.7.0", "v0.6.0-3-gabc1234-dirty", true},
		{"v0.7.0", "v0.7.0-rc1", true},
		{"v0.7.0", "v0.7.0-rc1-2-gabc1234", true},
		{"v0.6.0", "v0.7.0-rc1", false},
		{"v0.7.0", "dev", false},
		{"v0.7.0", "113527b", false},
		{"", "v0.6.0", false},
	} {
		if got := newerRelease(c.latest, c.cur); got != c.want {
			t.Errorf("newerRelease(%q, %q) = %v", c.latest, c.cur, got)
		}
	}
}

// newUpdateServer runs version v0.6.0 while GitHub has the given release.
func newUpdateServer(t *testing.T, tag string) *Server {
	t.Helper()
	old := Version
	Version = "v0.6.0"
	t.Cleanup(func() { Version = old })
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/o/r/releases/latest" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"tag_name":%q,"published_at":"2026-12-23T08:00:00Z"}`, tag)
	}))
	t.Cleanup(gh.Close)
	s := newTestServer(t)
	s.upd = &updater{repo: "o/r", api: gh.URL, dataDir: t.TempDir(), dir: t.TempDir(), client: gh.Client()}
	return s
}

func callUpdate(t *testing.T, h http.HandlerFunc) (int, updateView) {
	t.Helper()
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodPost, "/", nil))
	var v updateView
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v
}

func TestServerUpdate(t *testing.T) {
	s := newUpdateServer(t, "v0.7.0")
	request := s.upd.requestPath()

	if code, _ := callUpdate(t, s.startUpdate); code != http.StatusConflict {
		t.Fatalf("update before any release is known: %d", code)
	}
	if code, v := callUpdate(t, s.checkUpdate); code != 200 || !v.Available || v.Latest != "v0.7.0" || v.URL != "https://github.com/o/r/releases/tag/v0.7.0" {
		t.Fatalf("check: %d %+v", code, v)
	}
	if code, v := callUpdate(t, s.startUpdate); code != 200 || v.State != updateRequested {
		t.Fatalf("start: %d %+v", code, v)
	}
	if fi, err := os.Stat(request); err != nil || fi.Size() != 0 {
		t.Fatalf("request file: %v %v", fi, err)
	}
	if code, _ := callUpdate(t, s.startUpdate); code != http.StatusConflict {
		t.Fatalf("second start: %d", code)
	}

	// The helper takes over, then fails.
	status := func(body string) {
		if err := os.WriteFile(filepath.Join(s.upd.dir, "status"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(request)
	_ = os.WriteFile(filepath.Join(s.upd.dir, "log"), []byte("downloading"), 0o644)
	status(fmt.Sprintf("state=running\nstarted=%d\nmessage=\n", now()))
	if _, v := callUpdate(t, s.getUpdate); v.State != updateRunning || v.Log != "downloading" {
		t.Fatalf("running: %+v", v)
	}
	if code, _ := callUpdate(t, s.startUpdate); code != http.StatusConflict {
		t.Fatalf("start while running: %d", code)
	}
	status(fmt.Sprintf("state=running\nstarted=%d\n", now()-3600))
	if _, v := callUpdate(t, s.getUpdate); v.State != updateFailed {
		t.Fatalf("interrupted: %+v", v)
	}
	status("state=failed\nstarted=1\nmessage=It broke.\n")
	if _, v := callUpdate(t, s.getUpdate); v.State != updateFailed || v.Message != "It broke." {
		t.Fatalf("failed: %+v", v)
	}
	if code, v := callUpdate(t, s.startUpdate); code != 200 || v.State != updateRequested {
		t.Fatalf("retry: %d %+v", code, v)
	}

	// Nothing picks the retry up: it is withdrawn.
	past := time.Now().Add(-2 * updatePickupWait)
	if err := os.Chtimes(request, past, past); err != nil {
		t.Fatal(err)
	}
	if _, v := callUpdate(t, s.getUpdate); v.State != updateFailed || !strings.Contains(v.Message, "did not start") {
		t.Fatalf("no pickup: %+v", v)
	}
	if _, err := os.Stat(request); !os.IsNotExist(err) {
		t.Fatalf("stale request still there: %v", err)
	}
}

func TestServerUpdateRefused(t *testing.T) {
	s := newUpdateServer(t, "v0.6.0")
	if err := s.upd.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, _ := callUpdate(t, s.startUpdate); code != http.StatusConflict {
		t.Errorf("already current: %d", code)
	}

	s = newUpdateServer(t, "v0.7.0")
	s.upd.dir = "" // not set up by install.sh
	if err := s.upd.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, _ := callUpdate(t, s.startUpdate); code != http.StatusConflict {
		t.Errorf("no helper: %d", code)
	}
	if _, v := callUpdate(t, s.getUpdate); v.CanInstall || !v.Available || v.Command == "" {
		t.Errorf("no helper: %+v", v)
	}

	s = newUpdateServer(t, `nightly"><script>`)
	if code, _ := callUpdate(t, s.checkUpdate); code != http.StatusBadGateway {
		t.Errorf("odd tag accepted: %d", code)
	}
}
