package hardening

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"

	"ranium/internal/proto"
)

// Runs every check on this machine. Whatever they find, each must answer.
func TestRun(t *testing.T) {
	var n int
	for _, d := range proto.Checks {
		if d.OS == "" || d.OS == runtime.GOOS {
			n++
		}
	}
	results := Run(context.Background(), Options{ServerURL: "http://ranium.example.com"})
	if len(results) != n {
		t.Fatalf("got %d results, want %d", len(results), n)
	}
	for _, r := range results {
		t.Logf("%-25s %-8s %q %s", r.ID, r.Status, r.Evidence, r.Detail)
		if (r.Status == proto.CheckFail) != (len(r.Evidence) > 0) || (r.Status == proto.CheckNA || r.Status == proto.CheckUnknown) && r.Detail == "" {
			t.Errorf("incomplete result: %+v", r)
		}
		if r.Detail == "this agent doesn't have the check" {
			t.Errorf("%s isn't implemented", r.ID)
		}
	}
}

func TestCatalogue(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range proto.Checks {
		if seen[d.ID] || d.Name == "" || d.Problem == "" || d.Why == "" || d.Fix == "" || d.Area == "" || !slices.Contains([]string{"critical", "high", "medium", "low"}, d.Severity) {
			t.Errorf("incomplete or duplicate check: %+v", d)
		}
		seen[d.ID] = true
	}
	if len(proto.Checks) > proto.MaxCheckResults {
		t.Error("too many checks for one report")
	}
}

func TestRunCheck(t *testing.T) {
	res := func(found []string, err error) proto.CheckResult {
		return runCheck(context.Background(), "x", func(context.Context) ([]string, error) { return found, err })
	}
	var many []string
	for i := range 25 {
		many = append(many, fmt.Sprintf("item %02d", i))
	}
	if r := res(append(many, many...), nil); len(r.Evidence) != proto.MaxCheckEvidence || r.More != 5 {
		t.Errorf("got %d and %d more", len(r.Evidence), r.More)
	}
	if r := res(nil, errors.New("no access")); r.Status != proto.CheckUnknown || r.Detail != "no access" {
		t.Errorf("an error must not pass: %+v", r)
	}
	if r := res([]string{"a"}, errors.New("no access")); r.Status != proto.CheckFail || r.Detail == "" {
		t.Errorf("a finding must survive an error: %+v", r)
	}
	if r := runCheck(context.Background(), "x", func(context.Context) ([]string, error) { panic("oops") }); r.Status != proto.CheckUnknown {
		t.Errorf("a panic must not pass: %+v", r)
	}
}

func TestReachable(t *testing.T) {
	redis, x := port{"tcp", 6379}, port{"tcp", 1}
	got := reachable([]listener{{redis, "127.0.0.1", "a"}, {redis, "::1", "a"}, {redis, "::ffff:127.0.0.1", "a"}, {x, "0.0.0.0", "a"},
		{redis, "0.0.0.0", "redis-server"}, {redis, "::", ""}, {redis, "10.0.0.5", "docker-proxy"}}, exposed)
	if w := []string{"Redis port 6379/tcp on all addresses (redis-server)", "Redis port 6379/tcp on all addresses", "Redis port 6379/tcp on 10.0.0.5 (docker-proxy)"}; !slices.Equal(got, w) {
		t.Errorf("got %q", got)
	}
}

func TestAgentTransport(t *testing.T) {
	for _, c := range []struct {
		opt Options
		bad bool
	}{
		{Options{ServerURL: "https://ranium.example.com"}, false}, {Options{ServerURL: "https://ranium.example.com", InsecureTLS: true}, true},
		{Options{ServerURL: "http://10.0.0.1:8080"}, true}, {Options{ServerURL: "http://localhost:8080"}, false}, {Options{ServerURL: "http://[::1]:8080"}, false},
	} {
		if got, err := agentTransport(c.opt); err != nil || (len(got) > 0) != c.bad {
			t.Errorf("%+v: got %q, %v", c.opt, got, err)
		}
	}
}

func TestWindowsFacts(t *testing.T) {
	eval := func(js string) map[string]proto.CheckResult {
		var f winFacts
		if err := json.Unmarshal([]byte(js), &f); err != nil {
			t.Fatal(err)
		}
		out := map[string]proto.CheckResult{}
		for id, fn := range f.checks() {
			out[id] = runCheck(context.Background(), id, func(context.Context) ([]string, error) { return fn() })
		}
		return out
	}
	expect := func(name string, got map[string]proto.CheckResult, status string, ids ...string) {
		t.Helper()
		for _, id := range ids {
			if got[id].Status != status {
				t.Errorf("%s: %+v, want %s", name, got[id], status)
			}
		}
	}
	good := eval(`{"product_type":1,"errors":{},"firewall":{"Domain":true,"Private":true,"Public":true},"defender_real_time":true,"defender_mode":"Normal","other_antivirus":[],
		"smb1":false,"smb_signing":true,"rdp_denied":0,"rdp_nla":1,"enable_lua":1,"admin_consent":5,"guest_name":"Guest","guest_enabled":false,"auto_logon":"0","auto_logon_password":false,
		"wdigest":null,"lm_level":null,"no_lm_hash":1,"run_as_ppl":2,"installer_elevated":null,"secure_boot":"on","bitlocker":1}`)
	bad := eval(`{"product_type":1,"errors":{},"firewall":{"Domain":true,"Private":false,"Public":true},"defender_real_time":false,"defender_mode":"Normal","other_antivirus":[],
		"smb1":true,"smb_signing":false,"rdp_denied":0,"rdp_nla":0,"enable_lua":0,"guest_name":"Gast","guest_enabled":true,"auto_logon":"1","auto_logon_password":true,
		"wdigest":1,"lm_level":2,"no_lm_hash":0,"run_as_ppl":0,"installer_elevated":1,"secure_boot":"off","bitlocker":0}`)
	var ids []string
	for _, d := range proto.Checks {
		if d.OS == "windows" || d.ID == "secure-boot" {
			ids = append(ids, d.ID)
		}
	}
	if len(good) != len(ids) {
		t.Errorf("%d checks are implemented, %d in the catalogue", len(good), len(ids))
	}
	expect("good", good, proto.CheckPass, ids...)
	expect("bad", bad, proto.CheckFail, ids...)
	if e := bad["win-firewall"].Evidence; !slices.Equal(e, []string{"Off for the private profile"}) {
		t.Errorf("firewall evidence %q", e)
	}
	// Nothing readable must never look like a pass.
	broken := eval(`{"product_type":0,"errors":{"os":"x","firewall":"x","defender":"x","antivirus":"x","smb":"x","registry":"x","guest":"x","secure_boot":"x","bitlocker":"x"}}`)
	expect("broken", broken, proto.CheckUnknown, ids...)

	server := eval(`{"product_type":2,"errors":{"antivirus":"Invalid namespace"},"defender_real_time":false,"defender_mode":"Passive Mode","rdp_denied":1,"secure_boot":"unsupported"}`)
	expect("server", server, proto.CheckNA, "win-bitlocker", "win-guest", "win-rdp-nla", "secure-boot")
	expect("server", server, proto.CheckPass, "win-antivirus")
	other := eval(`{"defender_mode":"Not running","defender_real_time":false,"other_antivirus":[{"name":"Windows Defender","state":393472},{"name":"Other AV","state":266240}]}`)
	expect("other antivirus", other, proto.CheckPass, "win-antivirus")
	leftover := eval(`{"auto_logon":"0","auto_logon_password":true}`)
	expect("password left behind", leftover, proto.CheckFail, "win-autologon")
	expect("no password", eval(`{"auto_logon":"1","auto_logon_password":false}`), proto.CheckPass, "win-autologon")
}
