package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // schedules carry IANA zones; don't depend on the host having them

	"ranium/internal/proto"
)

// Schedules start patch deployments and agent updates later, once or
// repeatedly. A schedule stores the request rather than its jobs: targets,
// applicable updates and the agent build are all resolved when it fires.
//
// Endpoints must pick their job up within the start window; after that it
// expires. The window also bounds how late a run may start when the server was
// down at the scheduled time.
//
// Which endpoints a patch run includes depends on their last scan, so its
// online targets are scanned scanLead before the run. If those scans are still
// going when the run is due (it was scheduled at short notice, or the server
// was down), the run waits for them, up to scanWait after they started.
const (
	scheduleTick = 5 * time.Second
	scanLead     = 15 * time.Minute
	scanWait     = 10 * time.Minute
)

const (
	freqOnce    = "once"
	freqWeekly  = "weekly"  // on Days, every week
	freqMonthly = "monthly" // on Days, in the Week-th week of the month

	weekLast = 5 // Week value for "the last <weekday> of the month"
)

type ScheduleSpec struct {
	Name          string          `json:"name"`
	Kind          string          `json:"kind"` // patch | update_agent
	Params        json.RawMessage `json:"params"`
	EndpointIDs   []string        `json:"endpoint_ids,omitempty"`
	Filter        targetFilter    `json:"filter"`
	Freq          string          `json:"freq"`
	At            int64           `json:"at,omitempty"`   // once: unix time
	Days          []int           `json:"days,omitempty"` // 0 = Sunday
	Week          int             `json:"week,omitempty"` // monthly: 1-4, or weekLast
	Time          string          `json:"time,omitempty"` // HH:MM in TZ
	TZ            string          `json:"tz,omitempty"`
	WindowMinutes int             `json:"window_minutes"`
}

type Schedule struct {
	ID int64 `json:"id"`
	ScheduleSpec
	Enabled      bool   `json:"enabled"`
	NextRun      int64  `json:"next_run"` // 0 when disabled or finished
	LastRun      int64  `json:"last_run"`
	LastActionID int64  `json:"last_action_id"`
	LastResult   string `json:"last_result"` // why the last run started nothing
	CreatedBy    string `json:"created_by"`
	CreatedAt    int64  `json:"created_at"`

	scanFor      int64 // the NextRun that targets were last scanned for
	scanAt       int64
	scanActionID int64 // 0 if there was nothing to scan
}

// validate normalizes the spec and rejects what could not run.
func (sp *ScheduleSpec) validate() error {
	sp.Name = strings.TrimSpace(sp.Name)
	if len(sp.Name) > 200 {
		return reqError("the name is too long")
	}
	name := ""
	var patchWaves *proto.PatchRollout
	switch sp.Kind {
	case proto.JobPatch:
		var p proto.PatchParams
		if json.Unmarshal(sp.Params, &p) != nil {
			return reqError("invalid params")
		}
		if err := checkPatchParams(&p); err != nil {
			return err
		}
		var err error
		if patchWaves, err = patchRolloutParam(sp.Params); err != nil {
			return err
		}
		name = map[string]string{proto.PatchAll: "All updates", proto.PatchSecurity: "Security updates", proto.PatchSelected: "Selected updates"}[p.Mode]
		sp.Params = json.RawMessage(mustJSON(patchActionParams{p, patchWaves}))
	case proto.JobUpdateAgent:
		name = "Agent updates"
		if ro, ok := rolloutOf(sp.Params); ok {
			sp.Params = json.RawMessage(mustJSON(map[string]any{"rollout": ro}))
		} else {
			sp.Params = json.RawMessage(`{}`)
		}
	default:
		return reqError("only patch deployments and agent updates can be scheduled")
	}
	sp.Name = orDefault(sp.Name, name)

	if sp.WindowMinutes == 0 {
		sp.WindowMinutes = 4 * 60
	}
	if sp.WindowMinutes < 5 || sp.WindowMinutes > 7*24*60 {
		return reqError("the start window must be between 5 minutes and 7 days")
	}
	if patchWaves != nil && patchWaves.SoakMinutes >= sp.WindowMinutes {
		return reqError("the wait between waves must be shorter than the start window, or only the first wave would run")
	}
	switch sp.Freq {
	case freqOnce:
		if sp.At <= 0 {
			return reqError("pick a date and time")
		}
		sp.Days, sp.Week, sp.Time, sp.TZ = nil, 0, "", ""
		return nil
	case freqWeekly:
		sp.Week = 0
	case freqMonthly:
		if sp.Week < 1 || sp.Week > weekLast {
			return reqError("pick a week of the month")
		}
	default:
		return reqError("invalid schedule frequency")
	}
	sp.At = 0
	slices.Sort(sp.Days)
	sp.Days = slices.Compact(sp.Days)
	if len(sp.Days) == 0 {
		return reqError("pick at least one day")
	}
	if sp.Days[0] < 0 || sp.Days[len(sp.Days)-1] > 6 {
		return reqError("invalid day")
	}
	if _, err := time.Parse("15:04", sp.Time); err != nil {
		return reqError("pick a time")
	}
	if _, err := time.LoadLocation(sp.TZ); err != nil || sp.TZ == "" || sp.TZ == "Local" {
		return reqError(fmt.Sprintf("unknown time zone %q", sp.TZ))
	}
	return nil
}

// next returns the first run strictly after t, or 0 if there is none.
func (sp *ScheduleSpec) next(t time.Time) int64 {
	if sp.Freq == freqOnce {
		if sp.At > t.Unix() {
			return sp.At
		}
		return 0
	}
	loc, err := time.LoadLocation(sp.TZ)
	if err != nil {
		return 0
	}
	clock, err := time.Parse("15:04", sp.Time)
	if err != nil {
		return 0
	}
	from := t.In(loc)
	// Any weekday-of-month recurs within two months.
	for i := 0; i <= 70; i++ {
		c := time.Date(from.Year(), from.Month(), from.Day()+i, clock.Hour(), clock.Minute(), 0, 0, loc)
		if !c.After(t) || !slices.Contains(sp.Days, int(c.Weekday())) {
			continue
		}
		if sp.Freq == freqMonthly {
			last := c.AddDate(0, 0, 7).Month() != c.Month()
			if nth := (c.Day()-1)/7 + 1; (sp.Week == weekLast && !last) || (sp.Week != weekLast && nth != sp.Week) {
				continue
			}
		}
		return c.Unix()
	}
	return 0
}

// --- store ------------------------------------------------------------------

const scheduleCols = `id, spec, enabled, next_run, last_run, last_action_id, last_result, created_by, created_at, scan_for, scan_at, scan_action_id`

func (s *Store) Schedules() ([]*Schedule, error) {
	return s.querySchedules(`SELECT ` + scheduleCols + ` FROM schedules ORDER BY enabled DESC, CASE WHEN next_run=0 THEN 1 ELSE 0 END, next_run, id DESC`)
}

// DueSchedules lists the enabled schedules whose next run is at or before t.
func (s *Store) DueSchedules(t int64) ([]*Schedule, error) {
	return s.querySchedules(`SELECT `+scheduleCols+` FROM schedules WHERE enabled=1 AND next_run>0 AND next_run<=? ORDER BY next_run, id`, t)
}

func (s *Store) Schedule(id int64) (*Schedule, error) {
	l, err := s.querySchedules(`SELECT `+scheduleCols+` FROM schedules WHERE id=?`, id)
	if err == nil && len(l) == 0 {
		err = sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	return l[0], nil
}

func (s *Store) querySchedules(q string, args ...any) ([]*Schedule, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Schedule{}
	for rows.Next() {
		sc := &Schedule{}
		var spec string
		if err := rows.Scan(&sc.ID, &spec, &sc.Enabled, &sc.NextRun, &sc.LastRun, &sc.LastActionID, &sc.LastResult, &sc.CreatedBy, &sc.CreatedAt, &sc.scanFor, &sc.scanAt, &sc.scanActionID); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(spec), &sc.ScheduleSpec); err != nil {
			return nil, fmt.Errorf("schedule %d: %w", sc.ID, err)
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// SaveSchedule inserts a schedule, or updates it when it has an ID.
func (s *Store) SaveSchedule(sc *Schedule) error {
	if sc.ID == 0 {
		sc.CreatedAt = now()
		res, err := s.db.Exec(`INSERT INTO schedules(spec,enabled,next_run,created_by,created_at) VALUES(?,?,?,?,?)`,
			mustJSON(sc.ScheduleSpec), sc.Enabled, sc.NextRun, sc.CreatedBy, sc.CreatedAt)
		if err != nil {
			return err
		}
		sc.ID, err = res.LastInsertId()
		return err
	}
	res, err := s.db.Exec(`UPDATE schedules SET spec=?, enabled=?, next_run=?, scan_for=0 WHERE id=?`, mustJSON(sc.ScheduleSpec), sc.Enabled, sc.NextRun, sc.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteSchedule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM schedules WHERE id=?`, id)
	return err
}

// ClaimSchedule moves a due schedule on to its next run. It reports false if
// the schedule was rescheduled, turned off or removed since it was read, so a
// run starts at most once.
func (s *Store) ClaimSchedule(sc *Schedule, next int64) (bool, error) {
	res, err := s.db.Exec(`UPDATE schedules SET next_run=?, enabled=? WHERE id=? AND enabled=1 AND next_run=?`,
		next, next > 0, sc.ID, sc.NextRun)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordScheduleScan notes the scan started for a schedule's next run.
func (s *Store) RecordScheduleScan(sc *Schedule) error {
	_, err := s.db.Exec(`UPDATE schedules SET scan_for=?, scan_at=?, scan_action_id=? WHERE id=? AND next_run=?`,
		sc.scanFor, sc.scanAt, sc.scanActionID, sc.ID, sc.NextRun)
	return err
}

// ActionActive reports whether the action has unfinished jobs.
func (s *Store) ActionActive(id int64) (bool, error) {
	var active bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM jobs WHERE action_id=? AND status IN ('pending','queued','running'))`, id).Scan(&active)
	return active, err
}

func (s *Store) RecordScheduleRun(id, at, actionID int64, result string) error {
	_, err := s.db.Exec(`UPDATE schedules SET last_run=?, last_action_id=?, last_result=? WHERE id=?`, at, actionID, result, id)
	return err
}

// BusyEndpoints lists endpoints with an unfinished job of this kind that is
// already due, or a patch rollout still checking their health.
func (s *Store) BusyEndpoints(kind string) (map[string]bool, error) {
	t := now()
	rows, err := s.db.Query(`SELECT DISTINCT o.endpoint_id FROM jobs o JOIN actions a ON a.id=o.action_id
	  WHERE a.kind=? AND (o.status='running' OR (o.status IN ('queued','pending') AND a.not_before<=? AND a.expires_at>?) OR `+unsettledPatch+`)`, kind, t, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// --- running ----------------------------------------------------------------

func (s *Server) runSchedules(ctx context.Context) {
	t := time.NewTicker(scheduleTick)
	defer t.Stop()
	for {
		if err := s.startDueSchedules(time.Now()); err != nil {
			log.Printf("schedules: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) startDueSchedules(t time.Time) error {
	due, err := s.st.DueSchedules(t.Add(scanLead).Unix())
	if err != nil {
		return err
	}
	for _, sc := range due {
		deadline := sc.NextRun + int64(sc.WindowMinutes)*60
		if sc.Kind == proto.JobPatch && t.Unix() < deadline {
			wait, err := s.scanBeforeRun(sc, t.Unix(), deadline)
			if err != nil {
				return err
			}
			if wait {
				continue
			}
		}
		if t.Unix() < sc.NextRun {
			continue
		}
		ok, err := s.st.ClaimSchedule(sc, sc.next(t))
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if t.Unix() >= deadline {
			if err := s.st.RecordScheduleRun(sc.ID, sc.NextRun, 0, "Missed: the server was not running during the start window"); err != nil {
				return err
			}
			continue
		}
		if _, _, err := s.runSchedule(sc, deadline); err != nil {
			var re reqError
			if !errors.As(err, &re) { // otherwise there was simply nothing to do
				log.Printf("schedule %d (%s): %v", sc.ID, sc.Name, err)
			}
		}
	}
	return nil
}

// scanBeforeRun starts the scan for a patch schedule's next run if that hasn't
// happened yet, and reports whether the run should wait for its results.
func (s *Server) scanBeforeRun(sc *Schedule, t, deadline int64) (bool, error) {
	if sc.scanFor != sc.NextRun {
		a, _, err := s.startAction(createActionReq{
			Kind: proto.JobScan, Name: "Scan before " + sc.Name, EndpointIDs: sc.EndpointIDs, Filter: sc.Filter,
			expiresAt: t + int64(scanWait.Seconds()), onlineOnly: true,
		}, "schedule")
		var re reqError
		if err != nil && !errors.As(err, &re) {
			return false, err
		}
		sc.scanFor, sc.scanAt, sc.scanActionID = sc.NextRun, t, 0
		if err == nil {
			sc.scanActionID = a.ID
		}
		if err := s.st.RecordScheduleScan(sc); err != nil {
			return false, err
		}
	}
	// Leave a minute of the window to start the run in.
	if sc.scanActionID == 0 || t >= min(sc.scanAt+int64(scanWait.Seconds()), deadline-60) {
		return false, nil
	}
	return s.st.ActionActive(sc.scanActionID)
}

// runSchedule starts the schedule's action now and records the outcome.
func (s *Server) runSchedule(sc *Schedule, deadline int64) (*Action, int, error) {
	a, skipped, err := s.startAction(createActionReq{
		Kind: sc.Kind, Name: sc.Name, Params: sc.Params, EndpointIDs: sc.EndpointIDs, Filter: sc.Filter,
		expiresAt: deadline, skipBusy: true,
	}, "schedule")
	var id int64
	result := ""
	var re reqError
	switch {
	case err == nil:
		id = a.ID
	case errors.As(err, &re):
		result = "Nothing started: " + re.Error()
	default:
		result = "Failed to start: internal error, see the server log"
	}
	if rerr := s.st.RecordScheduleRun(sc.ID, time.Now().Unix(), id, result); rerr != nil {
		log.Printf("schedule %d: %v", sc.ID, rerr)
	}
	return a, skipped, err
}

// --- console API ------------------------------------------------------------

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request) {
	l, err := s.st.Schedules()
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, l)
}

// saveSchedule handles both create (POST) and replace (PUT with an id).
func (s *Server) saveSchedule(w http.ResponseWriter, r *http.Request) {
	sc := &Schedule{CreatedBy: userOf(r)}
	if r.Method == http.MethodPut {
		var ok bool
		if sc, ok = s.scheduleFromPath(w, r); !ok {
			return
		}
	}
	var req struct {
		ScheduleSpec
		Enabled *bool `json:"enabled"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := req.ScheduleSpec.validate(); err != nil {
		actionError(w, err)
		return
	}
	sc.ScheduleSpec = req.ScheduleSpec
	sc.Enabled = req.Enabled == nil || *req.Enabled
	sc.NextRun = 0
	if sc.Enabled {
		if sc.NextRun = sc.next(time.Now()); sc.NextRun == 0 {
			httpError(w, http.StatusBadRequest, "pick a time in the future")
			return
		}
	}
	if err := s.st.SaveSchedule(sc); errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "schedule not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, sc)
}

func (s *Server) scheduleFromPath(w http.ResponseWriter, r *http.Request) (*Schedule, bool) {
	id, ok := jobID(w, r)
	if !ok {
		return nil, false
	}
	sc, err := s.st.Schedule(id)
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "schedule not found")
		return nil, false
	} else if err != nil {
		serverError(w, err)
		return nil, false
	}
	return sc, true
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := jobID(w, r)
	if !ok {
		return
	}
	if err := s.st.DeleteSchedule(id); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// runScheduleNow starts an extra run; the next scheduled one is unaffected.
func (s *Server) runScheduleNow(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.scheduleFromPath(w, r)
	if !ok {
		return
	}
	a, skipped, err := s.runSchedule(sc, time.Now().Unix()+int64(sc.WindowMinutes)*60)
	if err != nil {
		actionError(w, err)
		return
	}
	writeJSON(w, map[string]any{"action": a, "skipped": skipped})
}
