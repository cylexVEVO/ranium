package agent

import (
	"context"
	"testing"
)

func TestSessionUser(t *testing.T) {
	for _, c := range []struct{ domain, user, want string }{
		{"CORP", "alice", `CORP\alice`},
		{"PC-01", "bob", "bob"},
		{"pc-01", "bob", "bob"},
		{"", "bob", "bob"},
	} {
		if got := sessionUser(c.domain, c.user, "PC-01"); got != c.want {
			t.Errorf("sessionUser(%q, %q) = %q, want %q", c.domain, c.user, got, c.want)
		}
	}
}

// Whether anyone is logged in depends on the machine, so this only checks
// that the Windows API calls work.
func TestLoggedInUsers(t *testing.T) {
	users, err := loggedInUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u == "" {
			t.Error("empty user name")
		}
	}
	t.Logf("users: %q", users)
}
