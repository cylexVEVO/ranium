package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ranium/internal/proto"
)

func request(s *Server, method, path, body, session, remote, forwarded string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Ranium", "1")
	r.RemoteAddr = remote
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
	}
	if session != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	s := newTestServer(t)
	mine, _ := s.st.CreateSession("admin", 1e12)
	other, _ := s.st.CreateSession("admin", 1e12)
	me := func(tok string) int { return request(s, "GET", "/api/me", "", tok, "10.0.0.1:1", "").Code }
	if w := request(s, "POST", "/api/settings/password", `{"current":"wrong","new":"new-password"}`, mine, "10.0.0.1:1", ""); w.Code != 400 || me(other) != 200 {
		t.Fatalf("wrong password: %d, other session %d", w.Code, me(other))
	}
	if w := request(s, "POST", "/api/settings/password", `{"current":"password","new":"new-password"}`, mine, "10.0.0.1:1", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if me(mine) != 200 || me(other) != 401 {
		t.Errorf("own session %d, other session %d", me(mine), me(other))
	}

	// The same password at start keeps sessions; another one ends them.
	s.opt.AdminPassword = "new-password"
	if err := s.bootstrap(); err != nil || me(mine) != 200 {
		t.Errorf("restart: %v, session %d", err, me(mine))
	}
	s.opt.AdminPassword = "reset-password"
	if err := s.bootstrap(); err != nil || me(mine) != 401 {
		t.Errorf("reset: %v, session %d", err, me(mine))
	}
}

func TestClientIP(t *testing.T) {
	s := newTestServer(t)
	var err error
	if s.opt.TrustedProxies, err = ParseProxies("127.0.0.1, 10.1.0.0/16,::1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ remote, forwarded, want string }{
		{"203.0.113.9:1", "", "203.0.113.9"},
		{"203.0.113.9:1", "192.0.2.1", "203.0.113.9"}, // not a proxy: ignored
		{"127.0.0.1:1", "192.0.2.1", "192.0.2.1"},
		{"[::ffff:127.0.0.1]:1", "192.0.2.1", "192.0.2.1"},
		{"127.0.0.1:1", "198.51.100.7, 192.0.2.1", "192.0.2.1"}, // the first is made up
		{"[::1]:1", "192.0.2.1, 10.1.2.3", "192.0.2.1"},
		{"[::1]:1", "2001:db8::1", "2001:db8::1"},
		{"127.0.0.1:1", "", "127.0.0.1"},
		{"127.0.0.1:1", "192.0.2.1, junk", "127.0.0.1"},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = c.remote
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := s.clientIP(r); got != c.want {
			t.Errorf("%s forwarded %q: %s, want %s", c.remote, c.forwarded, got, c.want)
		}
	}
	if _, err := ParseProxies("nginx"); err == nil {
		t.Error("accepted a host name")
	}
}

func TestLoginLimitPerClientBehindProxy(t *testing.T) {
	s := newTestServer(t)
	s.opt.TrustedProxies, _ = ParseProxies("127.0.0.1")
	for range 10 {
		s.fail.add("203.0.113.9")
	}
	login := func(from string) int {
		return request(s, "POST", "/api/login", `{"username":"admin","password":"password"}`, "", "127.0.0.1:1", from).Code
	}
	if a, b := login("203.0.113.9"), login("192.0.2.5"); a != 429 || b != 200 {
		t.Errorf("attacker %d, admin %d", a, b)
	}
}

func TestRebootAndPatchDoNotOverlap(t *testing.T) {
	for _, order := range [][2]string{{proto.JobPatch, proto.JobReboot}, {proto.JobReboot, proto.JobPatch}} {
		s := newTestServer(t)
		ep := addEndpoint(t, s, "a")
		for _, kind := range order {
			if err := s.st.CreateAction(&Action{Kind: kind, Params: json.RawMessage(`{}`), ExpiresAt: now() + 3600}, []JobSpec{{EndpointID: ep}}); err != nil {
				t.Fatal(err)
			}
		}
		want := func(step, kind string) int64 {
			t.Helper()
			jobs, err := s.st.DispatchJobs(context.Background(), ep)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "" && len(jobs) == 0 {
				return 0
			}
			if len(jobs) != 1 || jobs[0].Type != kind {
				t.Fatalf("%v, %s: got %v, want %q", order, step, jobs, kind)
			}
			return jobs[0].ID
		}
		id := want("first", order[0])
		want("while running", "")
		if err := s.st.JobResult(ep, id, proto.JobResult{Status: proto.StatusSucceeded}); err != nil {
			t.Fatal(err)
		}
		want("just finished", "")
		if _, err := s.st.db.Exec(`UPDATE jobs SET finished_at=? WHERE id=?`, now()-restartGrace-1, id); err != nil {
			t.Fatal(err)
		}
		want("after", order[1])
	}
}
