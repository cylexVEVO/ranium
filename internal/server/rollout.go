package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"ranium/internal/proto"
)

// Rolling agent updates. An update_agent action with rollout params creates
// its jobs as "pending"; advanceRollouts releases them in waves:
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
	rows, err := s.db.Query(`SELECT DISTINCT a.id FROM actions a JOIN jobs j ON j.action_id=a.id
	  WHERE a.kind=? AND a.not_before<=? AND a.expires_at>? AND (j.status IN ('pending','queued','running') OR (j.status='succeeded' AND j.result=''))
	    AND json_extract(a.params,'$.rollout') IS NOT NULL`, proto.JobUpdateAgent, t, t)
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
	exists, patching                    bool
}

// AdvanceRollout verifies finished jobs, halts on too many failures and
// releases the next wave. It returns the endpoints given new work.
func (s *Store) AdvanceRollout(actionID int64, onlineAfter int64) ([]string, error) {
	a, err := s.Action(actionID)
	if err != nil {
		return nil, err
	}
	ro, ok := rolloutOf(a.Params)
	if !ok {
		return nil, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t := now()
	rows, err := tx.Query(`SELECT j.id, j.endpoint_id, j.status, j.result, j.created_at, j.finished_at,
	    coalesce(json_extract(j.params,'$.sha256'),''), coalesce(json_extract(e.info,'$.agent_sha256'),''),
	    coalesce(e.last_seen,0), e.id IS NOT NULL,
	    EXISTS (SELECT 1 FROM jobs o JOIN actions oa ON oa.id=o.action_id WHERE o.endpoint_id=j.endpoint_id AND oa.kind='patch'
	      AND (o.status='running' OR (o.status='queued' AND oa.not_before<=? AND oa.expires_at>?)))
	  FROM jobs j LEFT JOIN endpoints e ON e.id=j.endpoint_id WHERE j.action_id=? ORDER BY j.id`, t, t, actionID)
	if err != nil {
		return nil, err
	}
	var jobs []*rolloutJob
	for rows.Next() {
		j := &rolloutJob{}
		if err := rows.Scan(&j.id, &j.endpoint, &j.status, &j.result, &j.createdAt, &j.finishedAt, &j.wantSHA, &j.haveSHA, &j.lastSeen, &j.exists, &j.patching); err != nil {
			rows.Close()
			return nil, err
		}
		jobs = append(jobs, j)
	}
	rows.Close()

	exec := func(q string, args ...any) error { _, err := tx.Exec(q, args...); return err }
	failures, inflight := 0, 0
	var pending []*rolloutJob
	for _, j := range jobs {
		switch j.status {
		case proto.StatusSucceeded:
			if j.result != "" {
				break // verified earlier
			}
			switch {
			case j.exists && j.wantSHA != "" && j.haveSHA == j.wantSHA:
				if err := exec(`UPDATE jobs SET result='{"verified":true}' WHERE id=?`, j.id); err != nil {
					return nil, err
				}
			case t-j.finishedAt > int64(rolloutVerifyWait.Seconds()):
				if err := exec(`UPDATE jobs SET status='failed', output=output || char(10) || ? WHERE id=?`,
					"[server] the agent did not check back in on the new build within 5 minutes", j.id); err != nil {
					return nil, err
				}
				failures++
			default:
				inflight++ // waiting for the restarted agent to check in
			}
		case proto.StatusFailed:
			failures++
		case proto.StatusRunning:
			inflight++
		case proto.StatusQueued:
			if t-j.createdAt > int64(rolloutPickupWait.Seconds()) {
				if err := exec(`UPDATE jobs SET status='expired', finished_at=?, output=? WHERE id=?`,
					t, "[server] the endpoint did not pick up the update within 10 minutes (offline?); skipped in this rollout", j.id); err != nil {
					return nil, err
				}
				continue
			}
			inflight++
		case proto.StatusPending:
			pending = append(pending, j)
		}
	}

	if failures >= ro.MaxFailures {
		if len(pending) > 0 {
			note := fmt.Sprintf("Rollout halted after %d failed update(s); %d endpoint(s) not updated.", failures, len(pending))
			if err := exec(`UPDATE jobs SET status='cancelled', finished_at=?, output=? WHERE action_id=? AND status='pending'`,
				t, "[server] "+note, actionID); err != nil {
				return nil, err
			}
			if err := exec(`UPDATE actions SET note=? WHERE id=?`, note, actionID); err != nil {
				return nil, err
			}
		}
		return nil, tx.Commit()
	}

	var woken []string
	if inflight == 0 && len(pending) > 0 {
		for _, j := range pending {
			if len(woken) == ro.BatchSize {
				break
			}
			if !j.exists || j.lastSeen < onlineAfter || j.patching {
				continue // offline or busy: try again in a later wave
			}
			// created_at doubles as "queued at" for the pickup timeout.
			if err := exec(`UPDATE jobs SET status='queued', created_at=? WHERE id=? AND status='pending'`, t, j.id); err != nil {
				return nil, err
			}
			woken = append(woken, j.endpoint)
		}
	}
	return woken, tx.Commit()
}
