package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"ranium/internal/proto"
)

// Patch deployments in waves. The rollout engine (rollout.go) releases the
// jobs; this file holds what is specific to patching: the options, and the
// health check that decides when an installed endpoint counts as done.
//
//   - A successful job is healthy once its endpoint has checked in again, after
//     the reboot if the job caused one, and every service in the rollout's list
//     is running. Services are looked up with the service_status sensor, so
//     agents need no support for rollouts.
//   - An endpoint that isn't back within patchBackWait (patchRebootWait with a
//     reboot), or whose services aren't all running patchServiceWait after
//     that, failed. A service that doesn't exist is not running, so a misspelt
//     name or a service an update removed halts the rollout rather than passing.
//   - Canary endpoints go first, all at once. Nothing else starts until one of
//     them is healthy; if none is, the rollout halts whatever the failure limit.
//     Canaries that are offline then join a later wave.
//   - The action's expiry (a schedule's start window) bounds when installs
//     start. Endpoints not reached by then expire, with a note on the action;
//     health checks of those already patched are still completed.
const (
	patchBackWait    = 10 * time.Minute
	patchRebootWait  = time.Hour // Windows can configure updates for a long time
	patchServiceWait = 5 * time.Minute

	serviceCheckEvery = 15 * time.Second
	serviceCheckLost  = 150 * time.Second // the agent gives a sensor 2 minutes

	maxWaveSize      = 100000
	maxSoakMinutes   = 24 * 60
	maxCheckServices = 10
)

// unsettledPatch matches a patch rollout job o whose health check isn't over.
const unsettledPatch = `(o.status='succeeded' AND o.health<>'' AND o.settled_at=0)`

// patchHealth is the state of a patch rollout job beyond its status.
type patchHealth struct {
	Canary bool `json:"canary,omitempty"`
	// Recorded with the job's result (JobResult).
	BootTime       int64 `json:"boot_time,omitempty"`
	RebootRequired int   `json:"reboot_required,omitempty"`

	Reboot  *bool  `json:"reboot,omitempty"`   // whether the job ended in a reboot
	BackAt  int64  `json:"back_at,omitempty"`  // when the endpoint was seen back
	CheckID int64  `json:"check_id,omitempty"` // sensor action asking for the services
	Detail  string `json:"detail,omitempty"`   // latest finding, or why the check failed
	AskedAt int64  `json:"asked_at,omitempty"` // start of the current round of questions
}

type patchActionParams struct {
	proto.PatchParams
	Rollout *proto.PatchRollout `json:"rollout,omitempty"`
}

// Same as the agent accepts (serviceNameRe).
var serviceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$`)

// patchRolloutParam reads and validates the rollout in patch params; nil means
// all endpoints at once. Unlike with agent updates, a rollout without a valid
// wave size is refused: it must not turn into patching everything at once.
func patchRolloutParam(params json.RawMessage) (*proto.PatchRollout, error) {
	var p struct {
		Rollout *proto.PatchRollout `json:"rollout"`
	}
	if json.Unmarshal(params, &p) != nil {
		return nil, reqError("invalid params")
	}
	ro := p.Rollout
	if ro == nil {
		return nil, nil
	}
	ro.Canaries = 0
	if ro.BatchSize < 1 || ro.BatchSize > maxWaveSize {
		return nil, reqError(fmt.Sprintf("the wave size must be between 1 and %d", maxWaveSize))
	}
	if ro.MaxFailures == 0 {
		ro.MaxFailures = 1
	}
	if ro.MaxFailures < 1 || ro.MaxFailures > maxWaveSize {
		return nil, reqError(fmt.Sprintf("the failure limit must be between 1 and %d", maxWaveSize))
	}
	if ro.SoakMinutes < 0 || ro.SoakMinutes > maxSoakMinutes {
		return nil, reqError("the wait between waves must be between 0 minutes and 24 hours")
	}
	ro.CanaryTag = strings.TrimSpace(ro.CanaryTag)
	if ro.CanaryTag != "" && !tagRe.MatchString(ro.CanaryTag) {
		return nil, reqError(fmt.Sprintf("invalid canary tag %q", ro.CanaryTag))
	}
	var services []string
	for _, n := range ro.Services {
		n = strings.TrimSpace(n)
		if n == "" || slices.Contains(services, n) {
			continue
		}
		if !serviceRe.MatchString(n) {
			return nil, reqError(fmt.Sprintf("invalid service name %q (letters, digits, @ . _ : -)", n))
		}
		services = append(services, n)
	}
	if len(services) > maxCheckServices {
		return nil, reqError(fmt.Sprintf("at most %d services can be checked", maxCheckServices))
	}
	ro.Services = services
	return ro, nil
}

// planPatchRollout holds the jobs back for the rollout and marks the canaries
// among them. busy is how many targets were left out as still busy, left what
// patch rules left out.
func planPatchRollout(ro *proto.PatchRollout, jobs []JobSpec, targets []*Endpoint, busy int, left *LeftOut) error {
	canary := map[string]bool{}
	if ro.CanaryTag != "" {
		for _, e := range targets {
			if slices.Contains(e.Tags, ro.CanaryTag) {
				canary[e.ID] = true
			}
		}
		if len(canary) == 0 {
			msg := fmt.Sprintf("no targeted endpoint is tagged %q to go first", ro.CanaryTag)
			if busy > 0 {
				msg += fmt.Sprintf("; %d endpoint(s) still have an earlier deployment in progress", busy)
			}
			return reqError(msg)
		}
	}
	for i := range jobs {
		jobs[i].Pending = true
		jobs[i].Health = &patchHealth{Canary: canary[jobs[i].EndpointID]}
		if jobs[i].Health.Canary {
			ro.Canaries++
		}
	}
	// A canary that needs nothing was patched before. One whose agent is too old
	// for the patch rules was not, so the others must not go ahead without it.
	if ro.CanaryTag != "" && ro.Canaries == 0 && left != nil {
		for _, e := range left.OldAgents {
			if canary[e.ID] {
				return reqError(fmt.Sprintf("no endpoint tagged %q can go first: the agent on %s is too old to enforce patch rules; update it first", ro.CanaryTag, e.Hostname))
			}
		}
	}
	return nil
}

// patchRolloutMinutes is how long a rollout without a start window may start
// installs: a week as for agent updates, plus the waits it was asked to make.
func patchRolloutMinutes(ro *proto.PatchRollout, jobs int) int {
	waves := (jobs+ro.BatchSize-1)/ro.BatchSize + 1
	return min(7*24*60+waves*ro.SoakMinutes, 30*24*60)
}

// --- health check -----------------------------------------------------------

type verdict int

const (
	verifyWaiting verdict = iota
	verifyPassed
	verifyFailed
)

// patchCheck is one look at a rollout's patched endpoints.
type patchCheck struct {
	tx       *sql.Tx
	a        *Action
	policy   string // reboot policy
	services []string
	t        int64
	since    int64 // no time limit starts before this (server start)
	slack    int64 // the online window; time limits allow for slow check-ins
	woken    []string
}

// limit is how long to wait, in minutes, and whether that has passed.
func (c *patchCheck) limit(start int64, d time.Duration) (minutes int64, over bool) {
	secs := max(int64(d.Seconds()), c.slack)
	return (secs + 59) / 60, c.t-max(start, c.since) > secs
}

// verify advances the health check of a job that reported success.
func (c *patchCheck) verify(j *rolloutJob) (verdict, error) {
	h := &j.health
	if h.Reboot == nil {
		r, err := c.rebootExpected(j)
		if err != nil {
			return verifyWaiting, err
		}
		h.Reboot = &r
		if err := c.save(j); err != nil {
			return verifyWaiting, err
		}
	}
	if h.BackAt == 0 {
		switch {
		case j.checkinAt > j.finishedAt && (!*h.Reboot || j.rebooted()):
			h.BackAt = c.t
			if err := c.save(j); err != nil {
				return verifyWaiting, err
			}
		case *h.Reboot:
			if m, over := c.limit(j.finishedAt, patchRebootWait); over {
				return c.settle(j, false, fmt.Sprintf("the endpoint was not back from its reboot within %d minutes", m))
			}
			return verifyWaiting, nil
		default:
			if m, over := c.limit(j.finishedAt, patchBackWait); over {
				return c.settle(j, false, fmt.Sprintf("the endpoint did not check in within %d minutes after installing", m))
			}
			return verifyWaiting, nil
		}
	}
	if len(c.services) > 0 {
		return c.checkServices(j)
	}
	return c.settle(j, true, c.backText(j))
}

func (c *patchCheck) backText(j *rolloutJob) string {
	if *j.health.Reboot {
		return "the endpoint is back from its reboot"
	}
	return "the endpoint checked in after installing"
}

// rebootExpected reports whether the agent rebooted the endpoint after the job.
func (c *patchCheck) rebootExpected(j *rolloutJob) (bool, error) {
	var done proto.PatchResult
	if j.result != "" && json.Unmarshal([]byte(j.result), &done) == nil && done.Rebooted {
		return false, nil // it restarted during the job
	}
	if c.policy != proto.RebootIfRequired {
		return c.policy == proto.RebootAlways, nil
	}
	var res struct {
		Reboot *bool `json:"reboot"`
	}
	if j.result != "" && json.Unmarshal([]byte(j.result), &res) == nil && res.Reboot != nil {
		return *res.Reboot, nil
	}
	// Agents from before PatchResult announce the reboot in their output only.
	var output string
	if err := c.tx.QueryRow(`SELECT output FROM jobs WHERE id=?`, j.id).Scan(&output); err != nil {
		return false, err
	}
	if strings.Contains(output, "... output truncated ...") {
		// The announcement may be cut off. The agent decided by the same check
		// it reported with the scan at the end of the job.
		return j.health.RebootRequired != 0, nil
	}
	return strings.Contains(output, "Rebooting in 10 seconds."), nil
}

// rebooted reports whether the endpoint has booted since the job finished. The
// agent reports the result first and reboots 10 seconds later, so a check-in in
// between must not count.
func (j *rolloutJob) rebooted() bool {
	// Uptime against the server's own clock: neither clock differences nor the
	// endpoint setting its clock matter. An endpoint that didn't reboot came up
	// before it even received the job.
	if j.uptime > 0 && j.checkinAt-j.uptime > j.finishedAt+5 {
		return true
	}
	// In an LXC container the uptime is the host's; its boot time is its own.
	// Elsewhere the two agree, and a boot time that moved without the uptime
	// only means that the clock was set.
	return j.health.BootTime > 0 && j.bootTime > j.health.BootTime+10 &&
		(j.uptime == 0 || j.bootTime > j.sampledAt-j.uptime+60)
}

// checkServices asks the endpoint for its services until they all run at the
// same time or the time limit passes.
func (c *patchCheck) checkServices(j *rolloutJob) (verdict, error) {
	h := &j.health
	if h.CheckID == 0 {
		var device bool
		if err := c.tx.QueryRow(`SELECT connection_id<>'' FROM endpoints WHERE id=?`, j.endpoint).Scan(&device); err != nil {
			return verifyWaiting, err
		}
		if device {
			return c.settle(j, true, c.backText(j)+"; it has no services to check")
		}
		res, err := c.tx.Exec(`INSERT INTO actions(kind,name,target,created_by,created_at,expires_at,parent_id) VALUES('sensor',?,?,'health check',?,?,?)`,
			fmt.Sprintf("Health check for action %d", c.a.ID), j.hostname, c.t, c.t+86400, c.a.ID)
		if err != nil {
			return verifyWaiting, err
		}
		h.CheckID, _ = res.LastInsertId()
		for _, name := range c.services {
			if _, err := c.tx.Exec(`INSERT INTO jobs(action_id,endpoint_id,params,status,created_at) VALUES(?,?,?,'queued',?)`,
				h.CheckID, j.endpoint, mustJSON(proto.SensorParams{Sensor: "service_status", Arg: name}), c.t); err != nil {
				return verifyWaiting, err
			}
		}
		return c.asked(j)
	}

	rows, err := c.tx.Query(`SELECT status, result, output, finished_at, coalesce(json_extract(params,'$.arg'),'') FROM jobs WHERE action_id=? ORDER BY id`, h.CheckID)
	if err != nil {
		return verifyWaiting, err
	}
	defer rows.Close()
	var bad, unsupported []string
	open, last := false, int64(0)
	for rows.Next() {
		var status, result, output, name string
		var finished int64
		if err := rows.Scan(&status, &result, &output, &finished, &name); err != nil {
			return verifyWaiting, err
		}
		last = max(last, finished)
		switch status {
		case proto.StatusSucceeded:
			var r proto.SensorResult
			_ = json.Unmarshal([]byte(result), &r)
			if state := strings.Join(r.Rows, ", "); !serviceRunning(state) {
				bad = append(bad, fmt.Sprintf("service %s is %s", name, orDefault(state, "unknown")))
			}
		case proto.StatusQueued, proto.StatusRunning:
			open = true
		default:
			if strings.Contains(output, "unknown sensor") || strings.Contains(output, "unsupported job type") {
				unsupported = append(unsupported, name)
			}
			bad = append(bad, fmt.Sprintf("service %s could not be checked", name))
		}
	}
	if err := rows.Err(); err != nil {
		return verifyWaiting, err
	}
	rows.Close()

	if !open {
		if len(unsupported) > 0 {
			return c.settle(j, false, "the agent is too old to check services; update it")
		}
		if len(bad) == 0 {
			return c.settle(j, true, c.backText(j)+", running: "+strings.Join(c.services, ", "))
		}
		if d := strings.Join(bad, ", "); d != h.Detail {
			h.Detail = d
			if err := c.save(j); err != nil {
				return verifyWaiting, err
			}
		}
	}
	if m, over := c.limit(h.BackAt, patchServiceWait); over {
		return c.settle(j, false, fmt.Sprintf("%s %d minutes after the endpoint was back", orDefault(h.Detail, "no answer about its services"), m))
	}
	// Ask again while services are starting, or if the answer got lost.
	if (open && c.t-h.AskedAt > int64(serviceCheckLost.Seconds())) || (!open && c.t-last >= int64(serviceCheckEvery.Seconds())) {
		if _, err := c.tx.Exec(`UPDATE jobs SET status='queued', result='', output='', started_at=0, finished_at=0 WHERE action_id=?`, h.CheckID); err != nil {
			return verifyWaiting, err
		}
		return c.asked(j)
	}
	return verifyWaiting, nil
}

func (c *patchCheck) asked(j *rolloutJob) (verdict, error) {
	j.health.AskedAt = c.t
	c.woken = append(c.woken, j.endpoint)
	return verifyWaiting, c.save(j)
}

// serviceRunning interprets service_status answers: systemd and OpenRC say
// active, Windows running.
func serviceRunning(state string) bool {
	return state == "active" || state == "reloading" || state == "running"
}

func (c *patchCheck) save(j *rolloutJob) error {
	_, err := c.tx.Exec(`UPDATE jobs SET health=? WHERE id=?`, mustJSON(j.health), j.id)
	return err
}

// settle ends the health check. why becomes part of the job's output.
func (c *patchCheck) settle(j *rolloutJob, ok bool, why string) (verdict, error) {
	v, line := verifyPassed, "[server] healthy: "+why
	if !ok {
		v, line = verifyFailed, "[server] not healthy: "+why
		j.status = proto.StatusFailed
	}
	j.health.Detail, j.settledAt = why, c.t
	if _, err := c.tx.Exec(`UPDATE jobs SET status=?, output=output || char(10) || ?, health=?, settled_at=? WHERE id=?`,
		j.status, line, mustJSON(j.health), c.t, j.id); err != nil {
		return v, err
	}
	_, err := c.tx.Exec(`UPDATE jobs SET status='cancelled', finished_at=? WHERE action_id=? AND status='queued'`, c.t, j.health.CheckID)
	return v, err
}

// --- releasing --------------------------------------------------------------

// patchFailures describes the failed jobs for the action's note.
func patchFailures(jobs []*rolloutJob) string {
	var l []string
	for _, j := range jobs {
		if j.status == proto.StatusFailed {
			why := "the installation failed"
			if j.settledAt > 0 {
				why = j.health.Detail
			}
			l = append(l, orDefault(j.hostname, j.endpoint)+": "+why)
		}
	}
	if len(l) > 3 {
		l = append(l[:3], fmt.Sprintf("and %d more", len(l)-3))
	}
	return strings.Join(l, "; ")
}

// stopPatchRollout ends the jobs that haven't started. Unlike in agent updates
// that includes those already released but not picked up yet.
func stopPatchRollout(tx *sql.Tx, a *Action, t int64, status, note string) error {
	if _, err := tx.Exec(`UPDATE jobs SET status=?, finished_at=?, output=? WHERE action_id=? AND status IN ('pending','queued')`,
		status, t, "[server] "+note, a.ID); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE actions SET note=? WHERE id=?`, note, a.ID)
	return err
}

// nextPatchWave picks the jobs that may go in the next wave (before offline and
// busy endpoints are passed over) and how many of them. A non-empty halt says
// why the rollout can't go on.
func nextPatchWave(ro proto.PatchRollout, jobs, pending []*rolloutJob, t int64) (next []*rolloutJob, size int, halt string) {
	last := int64(0) // when the last wave was over
	canaryDone := ro.Canaries == 0
	for _, j := range jobs {
		if j.status == proto.StatusSucceeded || j.status == proto.StatusFailed {
			last = max(last, j.finishedAt, j.settledAt)
		}
		if j.health.Canary && j.status == proto.StatusSucceeded || !j.health.Canary && j.wave > 0 {
			canaryDone = true
		}
	}
	if !canaryDone {
		for _, j := range pending {
			if j.health.Canary {
				next = append(next, j)
			}
		}
		if len(next) == 0 {
			return nil, 0, "no canary endpoint came out healthy"
		}
	}
	if last > 0 && t < last+int64(ro.SoakMinutes)*60 {
		return nil, 0, ""
	}
	if !canaryDone {
		return next, len(next), ""
	}
	return pending, ro.BatchSize, ""
}
