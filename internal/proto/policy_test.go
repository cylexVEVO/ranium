package proto

import (
	"strings"
	"testing"
)

func TestMatchPattern(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"openssl", "openssl", true},
		{"openssl", "openssl-libs", false},
		{"postgresql*", "postgresql", true},
		{"postgresql*", "postgresql-16", true},
		{"postgresql*", "libpostgresql", false},
		{"*-dev", "libssl-dev", true},
		{"*-dev", "libssl-dev-doc", false},
		{"lib*ssl*3", "libopenssl1.3", true},
		{"a*a", "a", false},
		{"a*b*b", "ab", false},
		{"*", "anything at all", true},
		{"packagekit", "PackageKit", true},
		{"g++", "g++", true},
		{"a.c", "abc", false}, // not a regular expression
	} {
		if got := MatchPattern(c.pattern, c.name); got != c.want {
			t.Errorf("MatchPattern(%q, %q) = %v", c.pattern, c.name, got)
		}
	}
}

func TestValidPattern(t *testing.T) {
	for _, ok := range []string{"*", "postgresql*", "KB5037771", "g++", "lib*-dev", "python3.12"} {
		if !ValidPattern(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "-oFoo", "a b", "a\nPin: x", "a\n", "/re/", "a;b", "a,b", "a?", "[ab]", "a**b", "$(x)", "src:x", strings.Repeat("a", 101)} {
		if ValidPattern(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPolicyBlocks(t *testing.T) {
	p := PatchPolicy{
		Exclude: []string{"postgresql*"},
		Hold:    []HoldPolicy{{Pattern: "lib*"}, {Pattern: "*ssl", SecurityExempt: true}},
		Allowed: map[string]string{"libold": "1", "postgresql-16": "1"},
	}
	for _, c := range []struct {
		u    Update
		want string
	}{
		{Update{ID: "vim", NewVersion: "1"}, ""},
		{Update{ID: "postgresql-16", NewVersion: "1"}, "excluded"}, // whatever Allowed says
		{Update{ID: "libold", NewVersion: "1"}, ""},
		{Update{ID: "libold", NewVersion: "2"}, "newer than 1"},
		{Update{ID: "libnew", NewVersion: "1", Security: true}, "held"},
		{Update{ID: "openssl", NewVersion: "1"}, "held"},
		{Update{ID: "openssl", NewVersion: "1", Security: true}, ""},
	} {
		if got := p.Blocks(c.u); (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.u, got, c.want)
		}
	}
}
