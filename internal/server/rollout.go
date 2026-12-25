package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"ranium/internal/proto"
)

// Rollouts in waves. An update_agent or patch action with rollout params
// creates its jobs as "pending"; advanceRollouts releases them in waves. What
// follows is how agent updates go; patchrollout.go has what differs for patches.
//
//   - A wave is done when every job in it has finished and each successful
//     agent has checked back in reporting the new build's SHA-256.
//   - An agent that reports success but isn't back on the new build within
//     rolloutVerifyWait counts as failed.
//   - Reaching max_failures halts the rollout: remaining jobs are cancelled.
//   - Only online endpoints are put in a wave. A queued job its endpoint
//     doesn't pick up within rolloutPickupWait (it went offline) is expired
//     without counting as a failure. Offline endpoints wait until they come
//     back or the action expires, and endpoints being patched until that is done.
const (
	rolloutTick       = 5 * time.Second
	rolloutVerifyWait = 5 * time.Minute
	rolloutPickupWait = 10 * time.Minute
)

func (s *Server) runRollouts(ctx context.Context) {
	t := time.NewTicker(rolloutTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.advanceRollouts(); err != nil {
			log.Printf("rollouts: %v", err)
		}
	}
}

func rolloutOf(params json.RawMessage) (proto.RolloutParams, bool) {
	var p struct {
		Rollout *proto.RolloutParams `json:"rollout"`
	}
	if json.Unmarshal(params, &p) != nil || p.Rollout == nil || p.Rollout.BatchSize < 1 {
		return proto.RolloutParams{}, false
	}
	if p.Rollout.MaxFailures < 1 {
		p.Rollout.MaxFailures = 1
	}
	return *p.Rollout, true
}

func (s *Server) advanceRollouts() error {
	ids, err := s.st.ActiveRollouts()
	if err != nil {
		return err
	}
	for _, id := range ids {
		woken, err := s.st.AdvanceRollout(id, s.onlineAfter())
		if err != nil {
			return fmt.Errorf("action %d: %w", id, err)
		}
		for _, ep := range woken {
			s.hub.notify(ep)
		}
	}
	return nil
}

// ActiveRollouts lists rollout actions that still have work to manage.
func (s *Store) ActiveRollouts() ([]int64, error) {
	t := now()
	// Patch rollouts stay active past their expiry: installs that started in
	// time are still verified, and endpoints not reached are accounted for.
	rows, err := s.db.Query(`SELECT a.id FROM actions a
	  WHERE a.kind IN ('update_agent','patch') AND a.not_before<=? AND json_extract(a.params,'$.rollout') IS NOT NULL
	    AND EXISTS (SELECT 1 FROM jobs o WHERE o.action_id=a.id AND CASE a.kind
	      WHEN 'patch' THEN o.status IN ('pending','queued','running') OR `+unsettledPatch+`
	      ELSE a.expires_at>? AND (o.status IN ('pending','queued','running') OR (o.status='succeeded' AND o.result='')) END)
	  ORDER BY a.id`, t, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type rolloutJob struct {
	id, createdAt, finishedAt, lastSeen int64
	endpoint, status, result            string
	wantSHA, haveSHA                    string
	exists, busy                        bool // busy: patching or agent update in progress

	// Patch rollouts only.
	hostname                               string
	wave                                   int
	settledAt                              int64
	health                                 patchHealth
	checkinAt, uptime, sampledAt, bootTime int64 // latest check-in: received, and what it said
}

// Whether something is in progress on j's endpoint that must not overlap with
// a job of the given kind. Pending jobs don't count: they are released by this
// same check. Parameters: now, now.
var rolloutBusy = map[string]string{
	proto.JobUpdateAgent: `EXISTS (SELECT 1 FROM jobs o JOIN actions oa ON oa.id=o.action_id WHERE o.endpoint_id=j.endpoint_id AND oa.kind='patch'
	      AND (o.status='running' OR (o.status='queued' AND oa.not_before<=? AND oa.expires_at>?) OR ` + unsettledPatch + `))`,
	// Any other patch job counts too: its reboot would hit this one. The time
	// limits are those of DispatchJobs and of verifying a new agent build.
	proto.JobPatch: fmt.Sprintf(`EXISTS (SELECT 1 FROM jobs o JOIN actions oa ON oa.id=o.action_id WHERE o.endpoint_id=j.endpoint_id
	      AND o.action_id<>j.action_id AND oa.kind IN ('patch','update_agent')
	      AND ((o.status='queued' AND oa.not_before<=? AND oa.expires_at>?) OR %s
	        OR (o.status='running' AND (oa.kind='patch' OR o.started_at>?1-1800))
	        OR (o.status IN ('succeeded','failed') AND o.finished_at>?1-%d)
	        OR (oa.kind='update_agent' AND o.status='succeeded' AND o.result='' AND o.finished_at>?1-%d AND json_extract(oa.params,'$.rollout') IS NOT NULL)))`,
		unsettledPatch, restartGrace, int(rolloutVerifyWait.Seconds())),
}

// AdvanceRollout verifies finished jobs, halts on too many failures and
// releases the next wave. It returns the endpoints given new work.
func (s *Store) AdvanceRollout(actionID int64, onlineAfter int64) ([]string, error) {
	a, err := s.Action(actionID)
	if err != nil {
		return nil, err
	}
	base, ok := rolloutOf(a.Params)
	if !ok {
		return nil, nil
	}
	patch := a.Kind == proto.JobPatch
	pp := patchActionParams{Rollout: &proto.PatchRollout{}}
	if patch {
		if err := json.Unmarshal(a.Params, &pp); err != nil {
			return nil, err
		}
	}
	ro := *pp.Rollout
	ro.RolloutParams = base
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t := now()
	rows, err := tx.Query(`SELECT j.id, j.endpoint_id, j.status, j.result, j.created_at, j.finished_at,
	    coalesce(json_extract(j.params,'$.sha256'),''), coalesce(json_extract(e.info,'$.agent_sha256'),''),
	    coalesce(e.last_seen,0), e.id IS NOT NULL, `+rolloutBusy[a.Kind]+`,
	    coalesce(e.hostname,''), j.wave, j.settled_at, j.health, coalesce((SELECT max(ts) FROM metrics m WHERE m.endpoint_id=j.endpoint_id),0),
	    coalesce(json_extract(e.metrics,'$.uptime'),0), coalesce(json_extract(e.metrics,'$.ts'),0), coalesce(json_extract(e.info,'$.boot_time'),0)
	  FROM jobs j LEFT JOIN endpoints e ON e.id=j.endpoint_id WHERE j.action_id=? ORDER BY j.id`, t, t, actionID)
	if err != nil {
		return nil, err
	}
	var jobs []*rolloutJob
	wave := 0
	for rows.Next() {
		j := &rolloutJob{}
		var health string
		if err := rows.Scan(&j.id, &j.endpoint, &j.status, &j.result, &j.createdAt, &j.finishedAt, &j.wantSHA, &j.haveSHA, &j.lastSeen, &j.exists, &j.busy,
			&j.hostname, &j.wave, &j.settledAt, &health, &j.checkinAt, &j.uptime, &j.sampledAt, &j.bootTime); err != nil {
			rows.Close()
			return nil, err
		}
		if health != "" {
			if err := json.Unmarshal([]byte(health), &j.health); err != nil {
				rows.Close()
				return nil, err
			}
		}
		wave = max(wave, j.wave)
		jobs = append(jobs, j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	exec := func(q string, args ...any) error { _, err := tx.Exec(q, args...); return err }
	check := &patchCheck{tx: tx, a: a, policy: pp.Reboot, services: ro.Services, t: t, since: s.opened, slack: t - onlineAfter}
	failures, inflight, queued := 0, 0, 0
	var pending []*rolloutJob
	for _, j := range jobs {
		switch j.status {
		case proto.StatusSucceeded:
			if (patch && j.settledAt > 0) || (!patch && j.result != "") {
				break // verified earlier
			}
			verify := check.verify
			if !patch {
				verify = func(j *rolloutJob) (verdict, error) { return verifyAgentBuild(tx, j, t) }
			}
			v, err := verify(j)
			if err != nil {
				return nil, err
			}
			switch v {
			case verifyFailed:
				failures++
			case verifyWaiting:
				inflight++
			}
		case proto.StatusFailed:
			failures++
		case proto.StatusRunning:
			inflight++
		case proto.StatusQueued:
			queuedAt, wait, what := j.createdAt, rolloutPickupWait, "update"
			if patch {
				queuedAt, what = max(queuedAt, s.opened), "job"
				if j.busy && j.lastSeen >= onlineAfter {
					wait = time.Hour // held back by an agent update that came in between
				}
			}
			if t-queuedAt > int64(wait.Seconds()) {
				j.status = proto.StatusExpired
				if err := exec(`UPDATE jobs SET status='expired', finished_at=?, output=? WHERE id=?`,
					t, fmt.Sprintf("[server] the endpoint did not pick up the %s within %d minutes (offline?); skipped in this rollout", what, int(wait.Minutes())), j.id); err != nil {
					return nil, err
				}
				continue
			}
			inflight++
			queued++
		case proto.StatusPending:
			pending = append(pending, j)
		}
	}
	woken := check.woken

	if failures >= ro.MaxFailures {
		if patch && len(pending)+queued > 0 {
			note := fmt.Sprintf("Rollout halted after %d failed endpoint(s), %d not patched. %s.", failures, len(pending)+queued, patchFailures(jobs))
			if err := stopPatchRollout(tx, a, t, proto.StatusCancelled, note); err != nil {
				return nil, err
			}
		} else if !patch && len(pending) > 0 {
			note := fmt.Sprintf("Rollout halted after %d failed update(s); %d endpoint(s) not updated.", failures, len(pending))
			if err := exec(`UPDATE jobs SET status='cancelled', finished_at=?, output=? WHERE action_id=? AND status='pending'`,
				t, "[server] "+note, actionID); err != nil {
				return nil, err
			}
			if err := exec(`UPDATE actions SET note=? WHERE id=?`, note, actionID); err != nil {
				return nil, err
			}
		}
		return woken, tx.Commit()
	}
	if patch && t >= a.ExpiresAt {
		if n := len(pending) + queued; n > 0 {
			note := fmt.Sprintf("The time for starting installs ran out before the rollout reached %d endpoint(s); they were not patched.", n)
			if err := stopPatchRollout(tx, a, t, proto.StatusExpired, note); err != nil {
				return nil, err
			}
		}
		return woken, tx.Commit()
	}

	if inflight == 0 && len(pending) > 0 {
		next, size := pending, ro.BatchSize
		if patch {
			var halt string
			if next, size, halt = nextPatchWave(ro, jobs, pending, t); halt != "" {
				note := fmt.Sprintf("Rollout halted: %s, %d endpoint(s) not patched.", halt, len(pending))
				if why := patchFailures(jobs); why != "" {
					note += " " + why + "."
				}
				if err := stopPatchRollout(tx, a, t, proto.StatusCancelled, note); err != nil {
					return nil, err
				}
			}
		}
		released := 0
		for _, j := range next {
			if released == size {
				break
			}
			if !j.exists || j.lastSeen < onlineAfter || j.busy {
				continue // offline or busy: try again in a later wave
			}
			// created_at doubles as "queued at" for the pickup timeout.
			if err := exec(`UPDATE jobs SET status='queued', created_at=?, wave=? WHERE id=? AND status='pending'`, t, wave+1, j.id); err != nil {
				return nil, err
			}
			released++
			woken = append(woken, j.endpoint)
		}
	}
	return woken, tx.Commit()
}

// verifyAgentBuild checks that an updated agent is back on the new build.
func verifyAgentBuild(tx *sql.Tx, j *rolloutJob, t int64) (verdict, error) {
	switch {
	case j.exists && j.wantSHA != "" && j.haveSHA == j.wantSHA:
		_, err := tx.Exec(`UPDATE jobs SET result='{"verified":true}' WHERE id=?`, j.id)
		return verifyPassed, err
	case t-j.finishedAt > int64(rolloutVerifyWait.Seconds()):
		_, err := tx.Exec(`UPDATE jobs SET status='failed', output=output || char(10) || ? WHERE id=?`,
			"[server] the agent did not check back in on the new build within 5 minutes", j.id)
		return verifyFailed, err
	}
	return verifyWaiting, nil // for the restarted agent to check in
}
