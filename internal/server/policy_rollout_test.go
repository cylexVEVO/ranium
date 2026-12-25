package server

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"ranium/internal/proto"
)

// ruledFleet is a fleet of current apt agents that each lack vim and nginx.
func ruledFleet(t *testing.T, names ...string) (*simFleet, []string) {
	f := &simFleet{t: t, s: newTestServer(t), names: map[string]string{}}
	f.s.st.opened = 0
	var ids []string
	for _, n := range names {
		id := addManaged(t, f.s, n, "apt", false, up("vim", "1"), up("nginx", "1"))
		f.names[id] = n
		ids = append(ids, id)
	}
	return f, ids
}

// finishWave installs on ep and has it check in again.
func (f *simFleet) finishWave(ep string) {
	f.t.Helper()
	f.install(ep, installed, 5)
	f.checkin(ep, 100000)
	f.exec(`UPDATE endpoints SET info=json_set(info,'$.pkg_manager','apt','$.patch_policy',?) WHERE id=?`, proto.PatchPolicyVersion, ep)
	f.tick()
}

func (f *simFleet) wantPackages(step, want string, hosts ...string) {
	f.t.Helper()
	params := jobParams(f.t, f.s, f.act)
	for _, h := range hosts {
		if got := strings.Join(params[h].Packages, " "); got != want || params[h].Policy == nil {
			f.t.Errorf("%s: %s gets %q (policy %v), want %q", step, h, got, params[h].Policy, want)
		}
	}
}

func TestRulesHoldInEveryWave(t *testing.T) {
	const waves = `"rollout":{"batch_size":1,"canary_tag":"canary"}`
	for _, scheduled := range []bool{false, true} {
		for _, rule := range []RuleSpec{{Kind: ruleExclude, Pattern: "nginx"}, {Kind: ruleHold, Pattern: "nginx", Days: 7}} {
			for _, params := range []string{`{"mode":"all",` + waves + `}`, `{"mode":"selected","packages":["vim","nginx"],` + waves + `}`} {
				f, eps := ruledFleet(t, "a", "b", "c", "d")
				_ = f.s.st.SetTags(eps[1], []string{"canary"})
				scan(t, f.s, eps[3], up("nginx", "1")) // nothing left for d
				addRule(t, f.s, rule)
				if scheduled {
					sc := addSchedule(t, f.s, ScheduleSpec{Kind: proto.JobPatch, WindowMinutes: 60, Freq: freqWeekly, Days: []int{0, 1, 2, 3, 4, 5, 6},
						Time: "02:00", TZ: "UTC", Params: json.RawMessage(params)}, now()-60)
					a, _, err := f.s.runSchedule(sc, now()+3600)
					if err != nil {
						t.Fatal(err)
					}
					f.act = a
				} else {
					f.start(params)
				}
				f.want("canary", eps, "pending queued pending ")
				f.wantPackages("start", "vim", "a", "b", "c")
				f.finishWave(eps[1])
				f.want("wave 2", eps, "queued succeeded pending ")
				f.finishWave(eps[0])
				f.want("wave 3", eps, "succeeded succeeded queued ")
				f.wantPackages("last wave", "vim", "c")
				f.finishWave(eps[2])
				if ids, _ := f.s.st.ActiveRollouts(); len(ids) != 0 || f.note() != "" {
					t.Errorf("not finished: %v %q", ids, f.note())
				}
			}
		}
	}
}

func TestRuleChangeReachesLaterWaves(t *testing.T) {
	f, eps := ruledFleet(t, "a", "b", "c")
	scan(t, f.s, eps[1], up("nginx", "1"))
	f.start(`{"mode":"all","rollout":{"batch_size":1}}`)
	f.finishWave(eps[0])
	f.want("wave 2", eps, "succeeded queued pending")
	addRule(t, f.s, RuleSpec{Kind: ruleExclude, Pattern: "nginx"})
	f.want("nothing left on b", eps, "succeeded cancelled pending")
	f.tick()
	f.want("the rollout goes on", eps, "succeeded cancelled queued")
	f.wantPackages("later wave", "vim", "c")
	f.finishWave(eps[2])
	f.want("done", eps, "succeeded cancelled succeeded")
}

func TestRolloutRefusedWithoutCanaryAgents(t *testing.T) {
	f, eps := ruledFleet(t, "a")
	old := addManaged(t, f.s, "old", "apt", true, up("vim", "1"))
	_ = f.s.st.SetTags(old, []string{"canary"})
	addRule(t, f.s, RuleSpec{Kind: ruleExclude, Pattern: "nginx"})
	req := createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","rollout":{"batch_size":1,"canary_tag":"canary"}}`)}
	if _, _, err := f.s.startAction(req, "test"); err == nil || !strings.Contains(err.Error(), "agent on old is too old") {
		t.Fatalf("went ahead without the canary: %v", err)
	}
	// Another canary that can enforce the rules is enough.
	_ = f.s.st.SetTags(eps[0], []string{"canary"})
	f.start(string(req.Params))
	f.want("other canary", eps, "queued")
}

func TestPolicyFromRequestIsIgnored(t *testing.T) {
	f, _ := ruledFleet(t, "a")
	f.start(`{"mode":"all","policy":{"mode":"all","exclude":["vim"]}}`)
	if p := jobParams(t, f.s, f.act)["a"]; p.Policy != nil || slices.Contains(p.Packages, "vim") {
		t.Errorf("job %+v", p)
	}
}
