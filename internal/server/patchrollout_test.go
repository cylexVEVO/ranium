package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"ranium/internal/proto"
)

// simFleet drives patch rollouts with simulated agents. Time doesn't pass:
// tests move the recorded timestamps back instead.
type simFleet struct {
	t   *testing.T
	s   *Server
	act *Action

	names map[string]string // jobs are created in hostname order
}

var vim = proto.Update{ID: "vim", Name: "vim"}

func newFleet(t *testing.T, names ...string) (*simFleet, []string) {
	f := &simFleet{t: t, s: newTestServer(t), names: map[string]string{}}
	f.s.st.opened = 0 // time limits don't wait for a server start
	var ids []string
	for _, n := range names {
		id := addEndpoint(t, f.s, n, vim)
		f.names[id] = n
		f.checkin(id, 100000)
		ids = append(ids, id)
	}
	return f, ids
}

func (f *simFleet) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.s.st.db.Exec(q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *simFleet) checkin(ep string, uptime int64) {
	f.t.Helper()
	f.checkinBoot(ep, uptime, now()-uptime)
}

func (f *simFleet) checkinBoot(ep string, uptime, boot int64) {
	f.t.Helper()
	err := f.s.st.Checkin(ep, proto.CheckinRequest{
		Info:    proto.SystemInfo{Hostname: f.names[ep], OS: "linux", Arch: "amd64", AgentSHA256: "old", BootTime: boot},
		Metrics: proto.Metrics{TS: now(), Uptime: uint64(uptime)},
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *simFleet) start(params string) {
	f.t.Helper()
	a, _, err := f.s.startAction(createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(params)}, "test")
	if err != nil {
		f.t.Fatal(err)
	}
	f.act = a
}

func (f *simFleet) tick() {
	f.t.Helper()
	if err := f.s.advanceRollouts(); err != nil {
		f.t.Fatal(err)
	}
}

// want compares job statuses, given in the order of eps.
func (f *simFleet) want(step string, eps []string, statuses string) {
	f.t.Helper()
	got := jobStatuses(f.t, f.s.st, f.act.ID)
	var l []string
	for _, ep := range eps {
		l = append(l, got[ep])
	}
	if g := strings.Join(l, " "); g != statuses {
		f.t.Fatalf("%s: %s, want %s", step, g, statuses)
	}
}

// install finishes the endpoint's patch job some seconds ago.
func (f *simFleet) install(ep string, res proto.JobResult, secondsAgo int64) {
	f.t.Helper()
	jobs, err := f.s.st.DispatchJobs(context.Background(), ep)
	if err != nil || len(jobs) != 1 || jobs[0].Type != proto.JobPatch {
		f.t.Fatalf("dispatch: %v %v", jobs, err)
	}
	if strings.Contains(string(jobs[0].Params), "rollout") {
		f.t.Errorf("rollout options sent to the agent: %s", jobs[0].Params)
	}
	if err := f.s.st.JobResult(ep, jobs[0].ID, res); err != nil {
		f.t.Fatal(err)
	}
	f.age(ep, secondsAgo)
}

// age moves a finished job into the past, along with what was known then.
func (f *simFleet) age(ep string, seconds int64) {
	f.t.Helper()
	f.exec(`UPDATE jobs SET finished_at=finished_at-?, started_at=started_at-? WHERE endpoint_id=? AND action_id=?`, seconds, seconds, ep, f.act.ID)
	f.exec(`UPDATE metrics SET ts=ts-? WHERE endpoint_id=?`, seconds+1, ep)
}

func (f *simFleet) note() string {
	f.t.Helper()
	a, err := f.s.st.Action(f.act.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return a.Note
}

func (f *simFleet) answerServices(ep string, states map[string]string) {
	f.t.Helper()
	jobs, err := f.s.st.DispatchJobs(context.Background(), ep)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(jobs) != len(states) {
		f.t.Fatalf("got %d service questions, want %d", len(jobs), len(states))
	}
	for _, j := range jobs {
		var p proto.SensorParams
		_ = json.Unmarshal(j.Params, &p)
		if j.Type != proto.JobSensor || p.Sensor != "service_status" {
			f.t.Fatalf("unexpected job %+v", j)
		}
		res := proto.JobResult{Status: proto.StatusSucceeded, Result: json.RawMessage(mustJSON(proto.SensorResult{Rows: []string{states[p.Arg]}}))}
		if e, ok := strings.CutPrefix(states[p.Arg], "error:"); ok {
			res = proto.JobResult{Status: proto.StatusFailed, Output: e}
		}
		if err := f.s.st.JobResult(ep, j.ID, res); err != nil {
			f.t.Fatal(err)
		}
	}
}

var (
	installed = proto.JobResult{Status: proto.StatusSucceeded, Result: json.RawMessage(`{"reboot":false}`)}
	rebooting = proto.JobResult{Status: proto.StatusSucceeded, Result: json.RawMessage(`{"reboot":true}`)}
	broken    = proto.JobResult{Status: proto.StatusFailed}
)

func TestPatchRolloutWaves(t *testing.T) {
	f, eps := newFleet(t, "a", "b", "c")
	f.start(`{"mode":"all","rollout":{"batch_size":2}}`)
	f.want("start", eps, "queued queued pending")
	f.install(eps[0], installed, 5)
	f.install(eps[1], installed, 5)
	f.tick()
	f.want("nobody has checked in", eps, "succeeded succeeded pending")
	f.checkin(eps[0], 100000)
	f.tick()
	f.want("one has checked in", eps, "succeeded succeeded pending")
	f.checkin(eps[1], 100000)
	f.tick()
	f.want("wave 1 verified", eps, "succeeded succeeded queued")
	f.install(eps[2], installed, 5)
	f.checkin(eps[2], 100000)
	f.tick()
	if ids, _ := f.s.st.ActiveRollouts(); len(ids) != 0 || f.note() != "" {
		t.Fatalf("not finished: %v %q", ids, f.note())
	}
	jobs, _ := f.s.st.Jobs(f.act.ID, "", 10, true)
	for _, j := range jobs {
		if want := map[string]int{eps[0]: 1, eps[1]: 1, eps[2]: 2}[j.EndpointID]; j.Wave != want || j.SettledAt == 0 || !strings.Contains(j.Output, "[server] healthy") {
			t.Errorf("job %+v, want wave %d", j, want)
		}
	}
}

func TestPatchWithoutRolloutIsUnchanged(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	f.start(`{"mode":"all"}`)
	f.want("start", eps, "queued queued")
	if string(f.act.Params) != `{"mode":"all","reboot":"never"}` {
		t.Errorf("params %s", f.act.Params)
	}
	if d := f.act.ExpiresAt - now(); d > 86400 {
		t.Errorf("expires in %d s", d)
	}
	f.install(eps[0], installed, 0)
	acts, err := f.s.st.unnotifiedActions(now())
	if err != nil || len(acts) != 1 || acts[0].active != 1 {
		t.Errorf("progress %+v %v", acts, err)
	}
	// It still expires through housekeeping, without a note.
	f.exec(`UPDATE actions SET expires_at=1`)
	_ = f.s.st.Housekeep(time.Hour)
	f.want("expired", eps, "succeeded expired")
}

func TestPatchRolloutCanary(t *testing.T) {
	f, eps := newFleet(t, "a", "b", "c", "d", "e")
	_ = f.s.st.SetTags(eps[2], []string{"canary"})
	_ = f.s.st.SetTags(eps[3], []string{"canary"})
	_ = f.s.st.SetTags(eps[4], []string{"canary"})
	f.exec(`UPDATE endpoints SET last_seen=0 WHERE id=?`, eps[4])
	f.start(`{"mode":"all","rollout":{"batch_size":1,"max_failures":2,"canary_tag":"canary"}}`)
	// Both online canaries go at once, whatever the wave size.
	f.want("canaries", eps, "pending pending queued queued pending")
	f.install(eps[2], broken, 5)
	f.install(eps[3], installed, 5)
	f.tick()
	f.want("canary not verified", eps, "pending pending failed succeeded pending")
	f.checkin(eps[3], 100000)
	f.tick()
	// One canary is healthy and the limit isn't reached; the offline one waits.
	f.want("after canaries", eps, "queued pending failed succeeded pending")
}

func TestPatchRolloutNeedsAHealthyCanary(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	_ = f.s.st.SetTags(eps[1], []string{"canary"})
	f.exec(`UPDATE endpoints SET last_seen=0 WHERE id=?`, eps[1])
	f.start(`{"mode":"all","rollout":{"batch_size":1,"max_failures":5,"canary_tag":"canary"}}`)
	f.want("waits for an offline canary", eps, "pending pending")
	f.checkin(eps[1], 100000)
	f.tick()
	f.want("canary online", eps, "pending queued")
	f.install(eps[1], broken, 5)
	f.tick()
	f.want("canary failed below the limit", eps, "cancelled failed")
	if !strings.Contains(f.note(), "no canary endpoint came out healthy") {
		t.Errorf("note %q", f.note())
	}
}

func TestPatchRolloutCanarySelection(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	req := createActionReq{Kind: proto.JobPatch, Params: json.RawMessage(`{"mode":"all","rollout":{"batch_size":1,"canary_tag":"canary"}}`)}
	if _, _, err := f.s.startAction(req, "test"); err == nil || !strings.Contains(err.Error(), "tagged") {
		t.Fatalf("no endpoint has the tag: %v", err)
	}
	// Up-to-date canaries were patched before; they don't hold up the others.
	_ = f.s.st.SetTags(eps[0], []string{"canary"})
	_ = f.s.st.SaveInventory(eps[0], proto.InventoryReport{ScannedAt: now()})
	f.start(string(req.Params))
	f.want("canary needs nothing", eps, " queued")
}

func TestPatchRolloutSoak(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	f.start(`{"mode":"all","rollout":{"batch_size":1,"soak_minutes":30}}`)
	f.install(eps[0], installed, 5)
	f.checkin(eps[0], 100000)
	f.tick()
	f.want("verified, waiting", eps, "succeeded pending")
	f.exec(`UPDATE jobs SET settled_at=settled_at-29*60, finished_at=finished_at-29*60 WHERE settled_at>0`)
	f.tick()
	f.want("after 29 minutes", eps, "succeeded pending")
	f.exec(`UPDATE jobs SET settled_at=settled_at-60, finished_at=finished_at-60 WHERE settled_at>0`)
	f.tick()
	f.want("after 30 minutes", eps, "succeeded queued")
}

func TestPatchRolloutReboot(t *testing.T) {
	for _, c := range []struct {
		name, policy string
		res          proto.JobResult
		reboots      bool
	}{
		{"reported", "if_required", rebooting, true},
		{"reported none", "if_required", installed, false},
		{"always, old agent", "always", proto.JobResult{Status: "succeeded"}, true},
		{"old agent rebooting", "if_required", proto.JobResult{Status: "succeeded", Output: "x\nRebooting in 10 seconds.\n"}, true},
		{"old agent not rebooting", "if_required", proto.JobResult{Status: "succeeded", Output: "done"}, false},
		{"old agent, never", "never", proto.JobResult{Status: "succeeded", Output: "A reboot is required"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, eps := newFleet(t, "a", "b")
			f.start(fmt.Sprintf(`{"mode":"all","reboot":%q,"rollout":{"batch_size":1}}`, c.policy))
			f.install(eps[0], c.res, 60)
			f.checkin(eps[0], 100060) // between the result and the reboot
			f.tick()
			if !c.reboots {
				f.want("checked in", eps, "succeeded queued")
				return
			}
			f.want("still up", eps, "succeeded pending")
			f.checkin(eps[0], 20)
			f.tick()
			f.want("rebooted", eps, "succeeded queued")
		})
	}
}

func TestPatchRolloutTruncatedOldAgentOutput(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	f.start(`{"mode":"all","reboot":"if_required","rollout":{"batch_size":1}}`)
	_ = f.s.st.SaveInventory(eps[0], proto.InventoryReport{ScannedAt: now(), RebootRequired: true})
	f.install(eps[0], proto.JobResult{Status: "succeeded", Output: "\n... output truncated ...\n"}, 60)
	f.checkin(eps[0], 100060)
	f.tick()
	f.want("still up", eps, "succeeded pending")
}

func TestPatchRolloutRebootInContainer(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	boot := now() - 5000
	f.checkinBoot(eps[0], 900000, boot) // an LXC guest sees the host's uptime
	f.start(`{"mode":"all","reboot":"always","rollout":{"batch_size":1}}`)
	f.install(eps[0], installed, 60)
	f.checkinBoot(eps[0], 900060, boot+1)
	f.tick()
	f.want("still up", eps, "succeeded pending")
	f.checkinBoot(eps[0], 900090, now()-10)
	f.tick()
	f.want("rebooted", eps, "succeeded queued")
}

// Setting the clock moves the boot time of a machine that didn't reboot.
func TestPatchRolloutClockStepIsNoReboot(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	f.start(`{"mode":"all","reboot":"always","rollout":{"batch_size":1}}`)
	f.install(eps[0], installed, 60)
	step := int64(7200)
	if err := f.s.st.Checkin(eps[0], proto.CheckinRequest{
		Info: proto.SystemInfo{Hostname: "a", BootTime: now() + step - 100060}, Metrics: proto.Metrics{TS: now() + step, Uptime: 100060},
	}); err != nil {
		t.Fatal(err)
	}
	f.tick()
	f.want("clock set", eps, "succeeded pending")
}

func TestPatchRolloutTimeouts(t *testing.T) {
	for _, c := range []struct {
		name  string
		res   proto.JobResult
		limit time.Duration
	}{{"no check-in", installed, patchBackWait}, {"no reboot", rebooting, patchRebootWait}} {
		t.Run(c.name, func(t *testing.T) {
			f, eps := newFleet(t, "a", "b")
			f.start(`{"mode":"all","reboot":"if_required","rollout":{"batch_size":1}}`)
			f.install(eps[0], c.res, int64(c.limit.Seconds())-60)
			f.tick()
			f.want("within the limit", eps, "succeeded pending")
			f.age(eps[0], 120)
			f.s.st.opened = now() // the server was down until now
			f.tick()
			f.want("server just started", eps, "succeeded pending")
			f.s.st.opened = 0
			f.tick()
			f.want("past the limit", eps, "failed cancelled")
			if n := f.note(); !strings.Contains(n, "halted") || !strings.Contains(n, "minutes") || !strings.Contains(n, "1 not patched") {
				t.Errorf("note %q", n)
			}
		})
	}
}

func TestPatchRolloutServices(t *testing.T) {
	setup := func(t *testing.T) (*simFleet, []string) {
		f, eps := newFleet(t, "a", "b")
		f.start(`{"mode":"all","rollout":{"batch_size":1,"services":["nginx"," sshd ","nginx"]}}`)
		f.install(eps[0], installed, 5)
		f.tick()
		if jobs, _ := f.s.st.DispatchJobs(context.Background(), eps[0]); len(jobs) != 0 {
			t.Fatalf("asked before the endpoint was back: %v", jobs)
		}
		f.checkin(eps[0], 100000)
		f.tick()
		return f, eps
	}
	again := func(f *simFleet) {
		f.exec(`UPDATE jobs SET finished_at=finished_at-60 WHERE action_id IN (SELECT id FROM actions WHERE kind='sensor')`)
		f.tick()
	}
	t.Run("start up late", func(t *testing.T) {
		f, eps := setup(t)
		f.answerServices(eps[0], map[string]string{"nginx": "active", "sshd": "activating"})
		f.tick()
		f.want("one is starting", eps, "succeeded pending")
		again(f)
		f.answerServices(eps[0], map[string]string{"nginx": "active", "sshd": "running"})
		f.tick()
		f.want("both run", eps, "succeeded queued")
	})
	t.Run("lost answer", func(t *testing.T) {
		f, eps := setup(t)
		if jobs, _ := f.s.st.DispatchJobs(context.Background(), eps[0]); len(jobs) != 2 {
			t.Fatal("not asked")
		}
		f.exec(`UPDATE jobs SET health=json_set(health,'$.asked_at',?) WHERE health<>''`, now()-int64(serviceCheckLost.Seconds())-1)
		f.tick()
		f.answerServices(eps[0], map[string]string{"nginx": "active", "sshd": "active"})
		f.tick()
		f.want("asked again", eps, "succeeded queued")
	})
	t.Run("missing", func(t *testing.T) {
		f, eps := setup(t)
		f.answerServices(eps[0], map[string]string{"nginx": "not-found", "sshd": "active"})
		f.tick()
		f.want("may still come", eps, "succeeded pending")
		f.exec(`UPDATE jobs SET health=json_set(health,'$.back_at',?) WHERE health<>''`, now()-int64(patchServiceWait.Seconds())-1)
		f.tick()
		f.want("time is up", eps, "failed cancelled")
		if !strings.Contains(f.note(), "service nginx is not-found") {
			t.Errorf("note %q", f.note())
		}
	})
	t.Run("agent too old", func(t *testing.T) {
		f, eps := setup(t)
		f.answerServices(eps[0], map[string]string{"nginx": `error:unknown sensor "service_status"`, "sshd": "error:x"})
		f.tick()
		f.want("unsupported", eps, "failed cancelled")
		if !strings.Contains(f.note(), "too old") {
			t.Errorf("note %q", f.note())
		}
	})
	t.Run("hidden from lists", func(t *testing.T) {
		f, eps := setup(t)
		qs, _ := f.s.st.Actions(10, proto.JobSensor)
		jobs, _ := f.s.st.Jobs(0, eps[0], 10, false)
		if len(qs) != 0 || len(jobs) != 1 {
			t.Errorf("%d questions, %d jobs listed", len(qs), len(jobs))
		}
	})
}

func TestPatchRolloutHaltStopsQueuedJobs(t *testing.T) {
	f, eps := newFleet(t, "a", "b", "c")
	f.start(`{"mode":"all","rollout":{"batch_size":2}}`)
	f.install(eps[0], broken, 5)
	f.tick()
	f.want("halted", eps, "failed cancelled cancelled")
	if jobs, _ := f.s.st.DispatchJobs(context.Background(), eps[1]); len(jobs) != 0 {
		t.Error("patched after the halt")
	}
	if n := f.note(); !strings.Contains(n, "the installation failed") || !strings.Contains(n, "2 not patched") {
		t.Errorf("note %q", n)
	}
}

func TestPatchRolloutOffline(t *testing.T) {
	f, eps := newFleet(t, "a", "b", "c")
	f.exec(`UPDATE endpoints SET last_seen=0 WHERE id=?`, eps[0])
	f.start(`{"mode":"all","rollout":{"batch_size":1}}`)
	f.want("passes over the offline one", eps, "pending queued pending")
	f.exec(`UPDATE jobs SET created_at=0 WHERE endpoint_id=?`, eps[1])
	f.tick()
	f.want("went offline", eps, "pending expired queued")
	f.install(eps[2], installed, 5)
	f.checkin(eps[2], 100000)
	f.tick()
	f.want("nobody else online", eps, "pending expired succeeded")
	f.checkin(eps[0], 100000)
	f.tick()
	f.want("back online", eps, "queued expired succeeded")
	if f.note() != "" {
		t.Errorf("counted as failures: %q", f.note())
	}
}

// Installs don't start after the expiry, those that started are still
// verified, and the action says what was left out.
func TestPatchRolloutExpiry(t *testing.T) {
	f, eps := newFleet(t, "a", "b", "c")
	f.start(`{"mode":"all","rollout":{"batch_size":1}}`)
	f.install(eps[0], installed, 5)
	f.exec(`UPDATE actions SET expires_at=?`, now()-1)
	if err := f.s.st.Housekeep(time.Hour); err != nil {
		t.Fatal(err)
	}
	f.tick()
	f.want("window closed", eps, "succeeded expired expired")
	if !strings.Contains(f.note(), "2 endpoint(s)") {
		t.Errorf("note %q", f.note())
	}
	acts, _ := f.s.st.unnotifiedActions(now())
	if acts[0].active != 1 {
		t.Errorf("finished before it is verified: %+v", acts[0])
	}
	f.checkin(eps[0], 100000)
	f.tick()
	if ids, _ := f.s.st.ActiveRollouts(); len(ids) != 0 {
		t.Error("verification did not finish")
	}
}

func TestScheduledPatchRollout(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	sp := ScheduleSpec{
		Kind: proto.JobPatch, WindowMinutes: 60, Freq: freqWeekly, Days: []int{0, 1, 2, 3, 4, 5, 6}, Time: "02:00", TZ: "UTC",
		Params: json.RawMessage(`{"mode":"all","rollout":{"batch_size":1,"soak_minutes":60}}`),
	}
	if err := sp.validate(); err == nil || !strings.Contains(err.Error(), "start window") {
		t.Fatalf("a wait as long as the window: %v", err)
	}
	sp.Params = json.RawMessage(`{"mode":"all","rollout":{"batch_size":1,"soak_minutes":20,"services":["nginx"],"canaries":7}}`)
	due := now() - 600
	sc := addSchedule(t, f.s, sp, due)
	if want := `{"mode":"all","reboot":"never","rollout":{"batch_size":1,"max_failures":1,"soak_minutes":20,"services":["nginx"]}}`; string(sc.Params) != want {
		t.Fatalf("saved %s", sc.Params)
	}
	a, _, err := f.s.runSchedule(sc, due+3600)
	if err != nil {
		t.Fatal(err)
	}
	f.act = a
	f.want("run", eps, "queued pending")
	if a.ExpiresAt != due+3600 {
		t.Errorf("expires %d", a.ExpiresAt)
	}
	// The next run leaves everyone out: one is being verified, one is waiting.
	f.install(eps[0], installed, 5)
	if _, _, err := f.s.runSchedule(sc, due+7200); err == nil || !strings.Contains(err.Error(), "in progress on 2") {
		t.Errorf("overlapping run: %v", err)
	}
}

func TestPatchRolloutAndAgentUpdatesDoNotOverlap(t *testing.T) {
	f, eps := newFleet(t, "a", "b")
	dispatch := func(ep string) string {
		t.Helper()
		jobs, err := f.s.st.DispatchJobs(context.Background(), ep)
		if err != nil {
			t.Fatal(err)
		}
		var l []string
		for _, j := range jobs {
			l = append(l, j.Type)
		}
		return strings.Join(l, ",")
	}
	update := func(params string, pending bool, ep string) *Action {
		a := &Action{Kind: proto.JobUpdateAgent, Params: json.RawMessage(params), ExpiresAt: now() + 3600}
		if err := f.s.st.CreateAction(a, []JobSpec{{EndpointID: ep, Params: proto.UpdateAgentParams{SHA256: "new"}, Pending: pending}}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	f.start(`{"mode":"all","reboot":"always","rollout":{"batch_size":1}}`)
	f.install(eps[0], rebooting, 300) // long past restartGrace

	// Neither kind of agent update reaches an endpoint that is being verified.
	update(`{}`, false, eps[0])
	waves := update(`{"rollout":{"batch_size":1,"max_failures":1}}`, true, eps[0])
	f.tick()
	if got := dispatch(eps[0]); got != "" {
		t.Fatalf("dispatched %q during the health check", got)
	}
	if got := jobStatuses(t, f.s.st, waves.ID)[eps[0]]; got != "pending" {
		t.Fatalf("agent update wave is %s", got)
	}
	// An agent update runs on the endpoint whose patch is still pending...
	other := update(`{}`, false, eps[1])
	if got := dispatch(eps[1]); got != "update_agent" {
		t.Fatalf("pending patch blocks the agent update: %q", got)
	}
	f.checkin(eps[0], 20)
	f.tick()
	// ...and the patch isn't released until that is over.
	f.want("agent update running", eps, "succeeded pending")
	f.exec(`UPDATE jobs SET status='succeeded', finished_at=? WHERE action_id=?`, now()-restartGrace-1, other.ID)
	f.tick()
	f.want("agent update over", eps, "succeeded queued")
	if got := dispatch(eps[0]); got != "update_agent,update_agent" {
		t.Fatalf("after the health check: %q", got)
	}
}

func TestPatchRolloutValidation(t *testing.T) {
	f, _ := newFleet(t, "a")
	for _, ro := range []string{
		`{}`, `{"batch_size":0}`, `{"batch_size":-1}`, `{"batch_size":1.5}`, `{"batch_size":"2"}`, `[]`, `"waves"`,
		`{"batch_size":1,"max_failures":-1}`, `{"batch_size":1,"soak_minutes":-5}`, `{"batch_size":1,"soak_minutes":1441}`,
		`{"batch_size":1,"canary_tag":"a b"}`, `{"batch_size":1,"services":["a;reboot"]}`, `{"batch_size":1,"services":["-x"]}`,
		`{"batch_size":1,"services":["a","b","c","d","e","f","g","h","i","j","k"]}`,
	} {
		params := json.RawMessage(`{"mode":"all","rollout":` + ro + `}`)
		_, _, err := f.s.startAction(createActionReq{Kind: proto.JobPatch, Params: params}, "test")
		if _, ok := err.(reqError); !ok {
			t.Errorf("action with %s: %v", ro, err)
		}
		sp := ScheduleSpec{Kind: proto.JobPatch, Params: params, Freq: freqOnce, At: now() + 60}
		if _, ok := sp.validate().(reqError); !ok {
			t.Errorf("schedule with %s accepted", ro)
		}
	}
	if n := actionCount(t, f.s); n != 0 {
		t.Errorf("%d actions created", n)
	}
}
