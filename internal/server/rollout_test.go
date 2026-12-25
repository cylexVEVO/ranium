package server

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"ranium/internal/proto"
)

func checkin(t *testing.T, st *Store, id, sha string) {
	t.Helper()
	err := st.Checkin(id, proto.CheckinRequest{Info: proto.SystemInfo{Hostname: id, OS: "linux", Arch: "amd64", AgentSHA256: sha}})
	if err != nil {
		t.Fatal(err)
	}
}

func jobStatuses(t *testing.T, st *Store, actionID int64) map[string]string {
	t.Helper()
	jobs, err := st.Jobs(actionID, "", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, j := range jobs {
		out[j.EndpointID] = j.Status
	}
	return out
}

// finish dispatches the endpoint's job and reports a result.
func finish(t *testing.T, st *Store, ep, status string) {
	t.Helper()
	jobs, err := st.DispatchJobs(context.Background(), ep)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("dispatch %s: %v (%d jobs)", ep, err, len(jobs))
	}
	if err := st.JobResult(ep, jobs[0].ID, proto.JobResult{Status: status}); err != nil {
		t.Fatal(err)
	}
}

func TestRollout(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var eps []string
	for i := 0; i < 6; i++ {
		id, _, err := st.Enroll(fmt.Sprintf("machine-%02d", i), "")
		if err != nil {
			t.Fatal(err)
		}
		checkin(t, st, id, "old")
		eps = append(eps, id)
	}
	offline := eps[1]
	if _, err := st.db.Exec(`UPDATE endpoints SET last_seen=0 WHERE id=?`, offline); err != nil {
		t.Fatal(err)
	}
	onlineAfter := now() - 60

	a := &Action{Kind: proto.JobUpdateAgent, Name: "update", Params: json.RawMessage(`{"rollout":{"batch_size":2,"max_failures":2}}`), ExpiresAt: now() + 3600}
	var specs []JobSpec
	for _, ep := range eps {
		specs = append(specs, JobSpec{EndpointID: ep, Params: proto.UpdateAgentParams{File: "ranium-agent-linux-amd64", SHA256: "new"}, Pending: true})
	}
	if err := st.CreateAction(a, specs); err != nil {
		t.Fatal(err)
	}
	advance := func() []string {
		t.Helper()
		woken, err := st.AdvanceRollout(a.ID, onlineAfter)
		if err != nil {
			t.Fatal(err)
		}
		return woken
	}

	// Wave 1: the first two online endpoints (the offline one is passed over).
	w1 := advance()
	if len(w1) != 2 || w1[0] != eps[0] || w1[1] != eps[2] {
		t.Fatalf("wave 1 = %v", w1)
	}
	if w := advance(); len(w) != 0 {
		t.Fatalf("released more while wave 1 is queued: %v", w)
	}
	finish(t, st, eps[0], proto.StatusSucceeded)
	finish(t, st, eps[2], proto.StatusSucceeded)
	if w := advance(); len(w) != 0 {
		t.Fatalf("released before the agents checked back in: %v", w)
	}
	checkin(t, st, eps[0], "new")
	checkin(t, st, eps[2], "new")

	// Wave 2 after both agents report the new build.
	w2 := advance()
	if len(w2) != 2 || w2[0] != eps[3] || w2[1] != eps[4] {
		t.Fatalf("wave 2 = %v", w2)
	}
	// One fails outright; the other "succeeds" but never comes back.
	finish(t, st, eps[3], proto.StatusFailed)
	finish(t, st, eps[4], proto.StatusSucceeded)
	if w := advance(); len(w) != 0 {
		t.Fatalf("released while waiting for verification: %v", w)
	}
	if _, err := st.db.Exec(`UPDATE jobs SET finished_at=? WHERE endpoint_id=?`, now()-int64(rolloutVerifyWait.Seconds())-1, eps[4]); err != nil {
		t.Fatal(err)
	}
	if w := advance(); len(w) != 0 {
		t.Fatalf("released after reaching max failures: %v", w)
	}

	got := jobStatuses(t, st, a.ID)
	want := map[string]string{
		eps[0]: "succeeded", eps[2]: "succeeded",
		eps[3]: "failed", eps[4]: "failed", // never checked back in
		offline: "cancelled", eps[5]: "cancelled", // halted
	}
	for ep, w := range want {
		if got[ep] != w {
			t.Errorf("%s: %s, want %s", ep, got[ep], w)
		}
	}
	act, _ := st.Action(a.ID)
	if act.Note == "" {
		t.Error("halt note not set")
	}
	ids, _ := st.ActiveRollouts()
	for _, id := range ids {
		if id == a.ID {
			t.Error("halted rollout still active")
		}
	}
	t.Logf("note: %s", act.Note)
}

func TestRolloutSkipsUnpickedJobs(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var eps []string
	for i := 0; i < 3; i++ {
		id, _, _ := st.Enroll(fmt.Sprintf("machine-%02d", i), "")
		checkin(t, st, id, "old")
		eps = append(eps, id)
	}
	a := &Action{Kind: proto.JobUpdateAgent, Name: "update", Params: json.RawMessage(`{"rollout":{"batch_size":1,"max_failures":1}}`), ExpiresAt: now() + 3600}
	var specs []JobSpec
	for _, ep := range eps {
		specs = append(specs, JobSpec{EndpointID: ep, Params: proto.UpdateAgentParams{SHA256: "new"}, Pending: true})
	}
	_ = st.CreateAction(a, specs)
	if w, _ := st.AdvanceRollout(a.ID, now()-60); len(w) != 1 {
		t.Fatalf("wave 1 = %v", w)
	}
	// The endpoint went offline before picking the job up: skipped after the
	// pickup timeout, not counted as a failure, and the rollout moves on.
	_, _ = st.db.Exec(`UPDATE jobs SET created_at=? WHERE endpoint_id=?`, now()-int64(rolloutPickupWait.Seconds())-1, eps[0])
	w, _ := st.AdvanceRollout(a.ID, now()-60)
	if got := jobStatuses(t, st, a.ID); got[eps[0]] != "expired" {
		t.Fatalf("stuck job: %v", got)
	}
	if w2, _ := st.AdvanceRollout(a.ID, now()-60); len(w)+len(w2) != 1 {
		t.Fatalf("rollout did not continue: %v %v", w, w2)
	}
}

// An agent update rollout stored before patch rollouts existed carries on.
func TestRolloutFromOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var eps []string
	var specs []JobSpec
	for i := 0; i < 2; i++ {
		id, _, _ := st.Enroll(fmt.Sprintf("machine-%02d", i), "")
		checkin(t, st, id, "old")
		eps = append(eps, id)
		specs = append(specs, JobSpec{EndpointID: id, Params: proto.UpdateAgentParams{SHA256: "new"}, Pending: true})
	}
	a := &Action{Kind: proto.JobUpdateAgent, Params: json.RawMessage(`{"rollout":{"batch_size":1,"max_failures":1}}`), ExpiresAt: now() + 3600}
	if err := st.CreateAction(a, specs); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AdvanceRollout(a.ID, now()-60); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"jobs DROP COLUMN wave", "jobs DROP COLUMN health", "jobs DROP COLUMN settled_at", "actions DROP COLUMN parent_id"} {
		if _, err := st.db.Exec("ALTER TABLE " + q); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	if st, err = OpenStore(path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	finish(t, st, eps[0], proto.StatusSucceeded)
	if ids, err := st.ActiveRollouts(); err != nil || len(ids) != 1 {
		t.Fatalf("active: %v %v", ids, err)
	}
	if w, err := st.AdvanceRollout(a.ID, now()-60); err != nil || len(w) != 0 {
		t.Fatalf("released before the new build is back: %v %v", w, err)
	}
	checkin(t, st, eps[0], "new")
	if w, err := st.AdvanceRollout(a.ID, now()-60); err != nil || len(w) != 1 || w[0] != eps[1] {
		t.Fatalf("wave 2: %v %v", w, err)
	}
}
