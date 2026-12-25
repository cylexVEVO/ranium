package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"ranium/internal/proto"
)

const schema = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,
  machine_id TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  info TEXT NOT NULL DEFAULT '{}',
  metrics TEXT NOT NULL DEFAULT '{}',
  tags TEXT NOT NULL DEFAULT '[]',
  updates TEXT NOT NULL DEFAULT '[]',
  update_count INTEGER NOT NULL DEFAULT 0,
  security_count INTEGER NOT NULL DEFAULT 0,
  reboot_required INTEGER NOT NULL DEFAULT 0,
  scanned_at INTEGER NOT NULL DEFAULT 0,
  scan_error TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS metrics (
  endpoint_id TEXT NOT NULL, ts INTEGER NOT NULL,
  cpu REAL NOT NULL, mem REAL NOT NULL, disk REAL NOT NULL, load1 REAL NOT NULL, rx REAL NOT NULL, tx REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS metrics_ep_ts ON metrics(endpoint_id, ts);
CREATE INDEX IF NOT EXISTS metrics_ts ON metrics(ts);
CREATE TABLE IF NOT EXISTS actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  params TEXT NOT NULL DEFAULT '{}',
  target TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  not_before INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_id INTEGER NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL,
  params TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL,
  output TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  started_at INTEGER NOT NULL DEFAULT 0,
  finished_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS jobs_ep_status ON jobs(endpoint_id, status);
CREATE INDEX IF NOT EXISTS jobs_action ON jobs(action_id);
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  spec TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  next_run INTEGER NOT NULL DEFAULT 0,
  last_run INTEGER NOT NULL DEFAULT 0,
  last_action_id INTEGER NOT NULL DEFAULT 0,
  last_result TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
-- Patch rules (policy.go). update_seen is when a version was first reported.
CREATE TABLE IF NOT EXISTS patch_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  spec TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS update_seen (
  pkg_manager TEXT NOT NULL, update_id TEXT NOT NULL, version TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (pkg_manager, update_id, version)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS patch_approvals (
  pkg_manager TEXT NOT NULL, update_id TEXT NOT NULL, version TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
  PRIMARY KEY (pkg_manager, update_id, version)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS action_left_out (
  action_id INTEGER PRIMARY KEY REFERENCES actions(id) ON DELETE CASCADE,
  data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at INTEGER NOT NULL);
`

type Store struct {
	db     *sql.DB
	opened int64         // when this server started; agents couldn't check in before
	sw     softwareIndex // software.go
}

func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: serialize writers, avoids SQLITE_BUSY
	if _, err := db.Exec(schema + connectionsSchema + softwareSchema + hardeningSchema); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	for _, c := range []struct{ table, col, def string }{
		{"actions", "note", `TEXT NOT NULL DEFAULT ''`},
		// Notification state (notify.go). Actions from before it existed count
		// as notified; CreateAction sets 0 on new ones.
		{"actions", "notified", `INTEGER NOT NULL DEFAULT 1`},
		{"actions", "notified_failures", `INTEGER NOT NULL DEFAULT 0`},
		{"endpoints", "alerts", `TEXT NOT NULL DEFAULT ''`},
		{"endpoints", "notify_offline", `INTEGER NOT NULL DEFAULT 1`},
		{"endpoints", "notify_offline_changed", `INTEGER NOT NULL DEFAULT 0`},
		{"endpoints", "connection_id", `TEXT NOT NULL DEFAULT ''`}, // devices only (connections.go)
		// The scan before a scheduled patch run (schedule.go).
		{"schedules", "scan_for", `INTEGER NOT NULL DEFAULT 0`},
		{"schedules", "scan_at", `INTEGER NOT NULL DEFAULT 0`},
		{"schedules", "scan_action_id", `INTEGER NOT NULL DEFAULT 0`},
		// Patch rollouts (patchrollout.go). parent_id marks the questions a
		// rollout asks for its health checks, which lists leave out.
		{"actions", "parent_id", `INTEGER NOT NULL DEFAULT 0`},
		{"jobs", "wave", `INTEGER NOT NULL DEFAULT 0`},
		{"jobs", "health", `TEXT NOT NULL DEFAULT ''`},       // patchHealth; only set on patch rollout jobs
		{"jobs", "settled_at", `INTEGER NOT NULL DEFAULT 0`}, // when the health check was over
	} {
		if err := addColumn(db, c.table, c.col, c.def); err != nil {
			return nil, fmt.Errorf("migrate: %w", err)
		}
	}
	st := &Store{db: db, opened: now()}
	if err := st.refreshSeen(); err != nil {
		return nil, fmt.Errorf("record known updates: %w", err)
	}
	if err := st.loadSoftware(); err != nil {
		return nil, fmt.Errorf("load software inventory: %w", err)
	}
	return st, nil
}

// addColumn adds a column to an existing table if it is missing (databases
// created by older versions).
func addColumn(db *sql.DB, table, col, def string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == col {
			return nil
		}
	}
	rows.Close()
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + def)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

// --- helpers ----------------------------------------------------------------

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func now() int64 { return time.Now().Unix() }

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// --- settings ---------------------------------------------------------------

func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, val)
	return err
}

// --- sessions ---------------------------------------------------------------

func (s *Store) CreateSession(user string, ttl time.Duration) (string, error) {
	tok := randToken(32)
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash,username,expires_at) VALUES(?,?,?)`, hashToken(tok), user, time.Now().Add(ttl).Unix())
	return tok, err
}

func (s *Store) SessionUser(tok string) (string, bool) {
	var u string
	err := s.db.QueryRow(`SELECT username FROM sessions WHERE token_hash=? AND expires_at>?`, hashToken(tok), now()).Scan(&u)
	return u, err == nil
}

func (s *Store) DeleteSession(tok string) {
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashToken(tok))
}

// SetPassword stores the admin password's hash and ends all sessions except
// the one with the token keep.
func (s *Store) SetPassword(hash, keep string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES('admin_password_hash',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, hash); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE token_hash<>?`, hashToken(keep)); err != nil {
		return err
	}
	return tx.Commit()
}

// --- endpoints --------------------------------------------------------------

// Enroll creates (or re-keys) the endpoint for a machine and returns its credentials.
func (s *Store) Enroll(machineID, hostname string) (id, token string, err error) {
	secret := randToken(32)
	t := now()
	err = s.db.QueryRow(`SELECT id FROM endpoints WHERE machine_id=?`, machineID).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id = randToken(8)
		_, err = s.db.Exec(`INSERT INTO endpoints(id,machine_id,token_hash,hostname,first_seen,last_seen) VALUES(?,?,?,?,?,?)`,
			id, machineID, hashToken(secret), hostname, t, t)
	case err == nil:
		_, err = s.db.Exec(`UPDATE endpoints SET token_hash=?, hostname=?, last_seen=? WHERE id=?`, hashToken(secret), hostname, t, id)
	}
	return id, id + "." + secret, err
}

// AuthEndpoint validates an agent bearer token of the form "<id>.<secret>".
func (s *Store) AuthEndpoint(token string) (string, bool) {
	id, secret, ok := strings.Cut(token, ".")
	if !ok {
		return "", false
	}
	var h string
	if err := s.db.QueryRow(`SELECT token_hash FROM endpoints WHERE id=?`, id).Scan(&h); err != nil {
		return "", false
	}
	return id, subtle.ConstantTimeCompare([]byte(h), []byte(hashToken(secret))) == 1
}

func (s *Store) Checkin(id string, req proto.CheckinRequest) error {
	m := req.Metrics
	t := now()
	if _, err := s.db.Exec(`UPDATE endpoints SET hostname=?, info=?, metrics=?, last_seen=? WHERE id=?`,
		req.Info.Hostname, mustJSON(req.Info), mustJSON(m), t, id); err != nil {
		return err
	}
	// Negative means that the device doesn't provide the value.
	has := func(v float64, name string) float64 {
		if slices.Contains(m.Lacks, name) {
			return -1
		}
		return v
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO metrics(endpoint_id,ts,cpu,mem,disk,load1,rx,tx) VALUES(?,?,?,?,?,?,?,?)`,
		id, t, has(m.CPUPercent, proto.LacksCPU), has(m.MemPercent, proto.LacksMem), has(m.MaxDiskPercent(), proto.LacksDisks),
		has(m.Load1, proto.LacksLoad), m.NetRxBps, m.NetTxBps); err != nil {
		return err
	}
	if err := saveInterfaces(tx, id, t, m.Interfaces); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveInventory(id string, r proto.InventoryReport) error {
	sec := 0
	for _, u := range r.Updates {
		if u.Security {
			sec++
		}
	}
	if r.Error != "" && len(r.Updates) == 0 {
		// Keep the previous update list when a scan fails outright.
		_, err := s.db.Exec(`UPDATE endpoints SET scan_error=?, reboot_required=?, scanned_at=?, last_seen=? WHERE id=?`,
			r.Error, r.RebootRequired, r.ScannedAt, now(), id)
		return err
	}
	if err := s.recordSeen(id, r.Updates); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE endpoints SET updates=?, update_count=?, security_count=?, reboot_required=?, scanned_at=?, scan_error=?, last_seen=? WHERE id=?`,
		mustJSON(r.Updates), len(r.Updates), sec, r.RebootRequired, r.ScannedAt, r.Error, now(), id)
	return err
}

type Endpoint struct {
	ID             string           `json:"id"`
	Hostname       string           `json:"hostname"`
	Info           proto.SystemInfo `json:"info"`
	Metrics        proto.Metrics    `json:"metrics"`
	Tags           []string         `json:"tags"`
	Updates        []proto.Update   `json:"updates,omitempty"`
	UpdateCount    int              `json:"update_count"`
	SecurityCount  int              `json:"security_count"`
	RebootRequired bool             `json:"reboot_required"`
	ScannedAt      int64            `json:"scanned_at"`
	ScanError      string           `json:"scan_error,omitempty"`
	FirstSeen      int64            `json:"first_seen"`
	LastSeen       int64            `json:"last_seen"`
	Online         bool             `json:"online"`
	AgentUpdate    bool             `json:"agent_update_available"` // set by the server, not stored
	NotifyOffline  bool             `json:"notify_offline"`         // whether going offline sends a notification
	// What patch rules say about Updates, by ID. Set by the server, not stored.
	UpdatePolicy map[string]*Decision `json:"update_policy,omitempty"`

	// Devices only: the connection, and the agent that monitors it.
	ConnectionID string `json:"connection_id,omitempty"`
	RelayID      string `json:"relay_id,omitempty"`
	Relay        string `json:"relay,omitempty"` // hostname

	notifyOfflineChanged int64 // when NotifyOffline last changed
}

const endpointCols = `id, hostname, info, metrics, tags, update_count, security_count, reboot_required, scanned_at, scan_error, first_seen, last_seen, notify_offline, notify_offline_changed, connection_id,
  coalesce((SELECT c.relay_id FROM connections c WHERE c.id=endpoints.connection_id),''),
  coalesce((SELECT r.hostname FROM connections c JOIN endpoints r ON r.id=c.relay_id WHERE c.id=endpoints.connection_id),'')`

func scanEndpoint(sc interface{ Scan(...any) error }, withUpdates bool, onlineAfter int64) (*Endpoint, error) {
	var e Endpoint
	var info, metrics, tags, updates string
	dest := []any{&e.ID, &e.Hostname, &info, &metrics, &tags, &e.UpdateCount, &e.SecurityCount, &e.RebootRequired, &e.ScannedAt, &e.ScanError, &e.FirstSeen, &e.LastSeen, &e.NotifyOffline, &e.notifyOfflineChanged, &e.ConnectionID, &e.RelayID, &e.Relay}
	if withUpdates {
		dest = append(dest, &updates)
	}
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(info), &e.Info)
	_ = json.Unmarshal([]byte(metrics), &e.Metrics)
	_ = json.Unmarshal([]byte(tags), &e.Tags)
	if e.Tags == nil {
		e.Tags = []string{}
	}
	if withUpdates {
		_ = json.Unmarshal([]byte(updates), &e.Updates)
	}
	e.Online = e.LastSeen >= onlineAfter
	return &e, nil
}

func (s *Store) Endpoints(onlineAfter int64, withUpdates bool) ([]*Endpoint, error) {
	cols := endpointCols
	if withUpdates {
		cols += ", updates"
	}
	rows, err := s.db.Query(`SELECT ` + cols + ` FROM endpoints ORDER BY hostname COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Endpoint
	for rows.Next() {
		e, err := scanEndpoint(rows, withUpdates, onlineAfter)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) Endpoint(id string, onlineAfter int64) (*Endpoint, error) {
	return scanEndpoint(s.db.QueryRow(`SELECT `+endpointCols+`, updates FROM endpoints WHERE id=?`, id), true, onlineAfter)
}

func (s *Store) SetTags(id string, tags []string) error {
	res, err := s.db.Exec(`UPDATE endpoints SET tags=? WHERE id=?`, mustJSON(tags), id)
	if n, _ := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// SetNotifyOffline turns offline notifications on or off for all the given
// endpoints, or for none of them if one doesn't exist.
func (s *Store) SetNotifyOffline(ids []string, on bool, at time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		res, err := tx.Exec(`UPDATE endpoints SET notify_offline=?, notify_offline_changed=CASE WHEN notify_offline<>? THEN ? ELSE notify_offline_changed END WHERE id=?`,
			on, on, at.Unix(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteEndpoint(id string) error {
	s.sw.mu.Lock() // before the connection, as in SaveSoftware
	defer s.sw.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM endpoints WHERE id=?`, `DELETE FROM metrics WHERE endpoint_id=?`, `DELETE FROM interface_metrics WHERE endpoint_id=?`, `DELETE FROM jobs WHERE endpoint_id=?`, `DELETE FROM software_hosts WHERE endpoint_id=?`,
		`DELETE FROM hardening_reports WHERE endpoint_id=?`, `DELETE FROM hardening_accepted WHERE endpoint_id=?`} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.sw.forget(id)
	return nil
}

type MetricPoint struct {
	TS   int64   `json:"ts"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
	Disk float64 `json:"disk"`
	Load float64 `json:"load"`
	Rx   float64 `json:"rx"`
	Tx   float64 `json:"tx"`
}

// MetricHistory returns averaged buckets; an empty endpointID averages the fleet.
func (s *Store) MetricHistory(endpointID string, since, bucket int64) ([]MetricPoint, error) {
	q := `SELECT (ts/?)*? AS b, avg(nullif(cpu,-1)), avg(nullif(mem,-1)), avg(nullif(disk,-1)), avg(nullif(load1,-1)), avg(rx), avg(tx) FROM metrics WHERE ts>=?`
	args := []any{bucket, bucket, since}
	if endpointID != "" {
		q += ` AND endpoint_id=?`
		args = append(args, endpointID)
	} else {
		// Fleet view: average per endpoint per bucket first so chatty agents don't dominate.
		q = `SELECT b, avg(c), avg(m), avg(d), avg(l), sum(r), sum(t) FROM (
		       SELECT (ts/?)*? AS b, endpoint_id, avg(nullif(cpu,-1)) c, avg(nullif(mem,-1)) m, avg(nullif(disk,-1)) d, avg(nullif(load1,-1)) l, avg(rx) r, avg(tx) t
		       FROM metrics WHERE ts>=? GROUP BY b, endpoint_id) GROUP BY b ORDER BY b`
		rows, err := s.db.Query(q, args...)
		return collectPoints(rows, err)
	}
	q += ` GROUP BY b ORDER BY b`
	rows, err := s.db.Query(q, args...)
	return collectPoints(rows, err)
}

func collectPoints(rows *sql.Rows, err error) ([]MetricPoint, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MetricPoint{}
	for rows.Next() {
		var p MetricPoint
		var cpu, mem, disk, load sql.NullFloat64 // null where no endpoint provides it
		if err := rows.Scan(&p.TS, &cpu, &mem, &disk, &load, &p.Rx, &p.Tx); err != nil {
			return nil, err
		}
		p.CPU, p.Mem, p.Disk, p.Load = cpu.Float64, mem.Float64, disk.Float64, load.Float64
		out = append(out, p)
	}
	return out, rows.Err()
}

// --- actions & jobs ---------------------------------------------------------

type Action struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	Name      string          `json:"name"`
	Params    json.RawMessage `json:"params"`
	Target    string          `json:"target"`
	CreatedBy string          `json:"created_by"`
	CreatedAt int64           `json:"created_at"`
	NotBefore int64           `json:"not_before"`
	ExpiresAt int64           `json:"expires_at"`
	Note      string          `json:"note,omitempty"` // e.g. why a rollout halted
	Counts    map[string]int  `json:"counts"`
	Total     int             `json:"total"`
	LeftOut   *LeftOut        `json:"left_out,omitempty"` // what patch rules kept out; not in lists
}

type JobSpec struct {
	EndpointID string
	Params     any
	Pending    bool         // held back for a later rollout wave
	Health     *patchHealth // set on patch rollout jobs
}

func (s *Store) CreateAction(a *Action, jobs []JobSpec) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a.CreatedAt = now()
	res, err := tx.Exec(`INSERT INTO actions(kind,name,params,target,created_by,created_at,not_before,expires_at,notified) VALUES(?,?,?,?,?,?,?,?,0)`,
		a.Kind, a.Name, string(a.Params), a.Target, a.CreatedBy, a.CreatedAt, a.NotBefore, a.ExpiresAt)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	a.Counts = map[string]int{}
	for _, j := range jobs {
		st := proto.StatusQueued
		if j.Pending {
			st = proto.StatusPending
		}
		health := ""
		if j.Health != nil {
			health = mustJSON(j.Health)
		}
		if _, err := tx.Exec(`INSERT INTO jobs(action_id,endpoint_id,params,status,created_at,health) VALUES(?,?,?,?,?,?)`,
			a.ID, j.EndpointID, mustJSON(j.Params), st, a.CreatedAt, health); err != nil {
			return err
		}
		a.Counts[st]++
	}
	a.Total = len(jobs)
	return tx.Commit()
}

func (s *Store) Actions(limit int, kind string) ([]*Action, error) {
	q := `SELECT id,kind,name,params,target,created_by,created_at,not_before,expires_at,note FROM actions`
	args := []any{}
	if kind != "" {
		q += ` WHERE parent_id=0 AND kind=?`
		args = append(args, kind)
	} else {
		q += ` WHERE kind<>'sensor'`
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	var out []*Action
	ids := map[int64]*Action{}
	for rows.Next() {
		a := &Action{Counts: map[string]int{}}
		var params string
		if err := rows.Scan(&a.ID, &a.Kind, &a.Name, &params, &a.Target, &a.CreatedBy, &a.CreatedAt, &a.NotBefore, &a.ExpiresAt, &a.Note); err != nil {
			rows.Close()
			return nil, err
		}
		a.Params = json.RawMessage(params)
		out = append(out, a)
		ids[a.ID] = a
	}
	rows.Close()
	if len(out) == 0 {
		return []*Action{}, nil
	}
	crow, err := s.db.Query(`SELECT action_id, status, count(*) FROM jobs WHERE action_id>=? GROUP BY action_id, status`, out[len(out)-1].ID)
	if err != nil {
		return nil, err
	}
	defer crow.Close()
	for crow.Next() {
		var id int64
		var st string
		var n int
		if err := crow.Scan(&id, &st, &n); err != nil {
			return nil, err
		}
		if a := ids[id]; a != nil {
			a.Counts[st] = n
			a.Total += n
		}
	}
	return out, crow.Err()
}

func (s *Store) Action(id int64) (*Action, error) {
	a := &Action{Counts: map[string]int{}}
	var params string
	err := s.db.QueryRow(`SELECT id,kind,name,params,target,created_by,created_at,not_before,expires_at,note FROM actions WHERE id=?`, id).
		Scan(&a.ID, &a.Kind, &a.Name, &params, &a.Target, &a.CreatedBy, &a.CreatedAt, &a.NotBefore, &a.ExpiresAt, &a.Note)
	if err != nil {
		return nil, err
	}
	a.Params = json.RawMessage(params)
	return a, nil
}

type JobRow struct {
	ID         int64           `json:"id"`
	ActionID   int64           `json:"action_id"`
	ActionName string          `json:"action_name,omitempty"`
	ActionKind string          `json:"action_kind,omitempty"`
	EndpointID string          `json:"endpoint_id"`
	Hostname   string          `json:"hostname"`
	Params     json.RawMessage `json:"params,omitempty"`
	Status     string          `json:"status"`
	Output     string          `json:"output,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	CreatedAt  int64           `json:"created_at"`
	StartedAt  int64           `json:"started_at"`
	FinishedAt int64           `json:"finished_at"`
	// Patch rollouts only; set by Jobs.
	Wave      int             `json:"wave,omitempty"`
	SettledAt int64           `json:"settled_at,omitempty"`
	Health    json.RawMessage `json:"health,omitempty"`
}

// Jobs lists jobs by action or by endpoint. Output is included only when withOutput is set.
func (s *Store) Jobs(actionID int64, endpointID string, limit int, withOutput bool) ([]*JobRow, error) {
	outCol := `''`
	if withOutput {
		outCol = `j.output`
	}
	q := `SELECT j.id, j.action_id, a.name, a.kind, j.endpoint_id, coalesce(e.hostname, '[deleted]'), j.params, j.status, ` + outCol + `, j.result,
	        j.created_at, j.started_at, j.finished_at, j.wave, j.settled_at, j.health
	      FROM jobs j JOIN actions a ON a.id=j.action_id LEFT JOIN endpoints e ON e.id=j.endpoint_id WHERE `
	var args []any
	if actionID > 0 {
		q += `j.action_id=? ORDER BY e.hostname COLLATE NOCASE`
		args = append(args, actionID)
	} else {
		q += `j.endpoint_id=? AND a.parent_id=0 ORDER BY j.id DESC`
		args = append(args, endpointID)
	}
	q += ` LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*JobRow{}
	for rows.Next() {
		j := &JobRow{}
		var params, result, health string
		if err := rows.Scan(&j.ID, &j.ActionID, &j.ActionName, &j.ActionKind, &j.EndpointID, &j.Hostname, &params, &j.Status, &j.Output, &result,
			&j.CreatedAt, &j.StartedAt, &j.FinishedAt, &j.Wave, &j.SettledAt, &health); err != nil {
			return nil, err
		}
		j.Params = json.RawMessage(params)
		if result != "" {
			j.Result = json.RawMessage(result)
		}
		if health != "" {
			j.Health = json.RawMessage(health)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) Job(id int64) (*JobRow, error) {
	j := &JobRow{}
	var params, result string
	err := s.db.QueryRow(`SELECT j.id, j.action_id, a.name, a.kind, j.endpoint_id, coalesce(e.hostname,'[deleted]'), j.params, j.status, j.output, j.result,
	        j.created_at, j.started_at, j.finished_at
	      FROM jobs j JOIN actions a ON a.id=j.action_id LEFT JOIN endpoints e ON e.id=j.endpoint_id WHERE j.id=?`, id).
		Scan(&j.ID, &j.ActionID, &j.ActionName, &j.ActionKind, &j.EndpointID, &j.Hostname, &params, &j.Status, &j.Output, &result, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	if err != nil {
		return nil, err
	}
	j.Params = json.RawMessage(params)
	if result != "" {
		j.Result = json.RawMessage(result)
	}
	return j, nil
}

// restartGrace is how long after a patch or agent-update job reports its result
// the endpoint may still be about to reboot or restart its agent.
const restartGrace = 60

// DispatchJobs atomically claims the endpoint's runnable jobs.
//
// Patch, agent-update and reboot jobs never overlap on an endpoint: a reboot
// would interrupt a running installation, as would the agent's restart after
// replacing itself, and a reboot after patching an agent update. The later one
// stays queued until the earlier one is over. In a patch rollout that includes
// the health check, which a restart would disturb.
func (s *Store) DispatchJobs(ctx context.Context, endpointID string) ([]proto.Job, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t := now()
	rows, err := tx.QueryContext(ctx, `SELECT j.id, a.kind, j.params FROM jobs j JOIN actions a ON a.id=j.action_id
	   WHERE j.endpoint_id=? AND j.status='queued' AND a.not_before<=? AND a.expires_at>?
	     AND NOT (a.kind IN ('patch','update_agent','reboot') AND EXISTS (
	       SELECT 1 FROM jobs o JOIN actions oa ON oa.id=o.action_id
	       WHERE o.endpoint_id=j.endpoint_id AND oa.kind IN ('patch','update_agent','reboot') AND oa.kind<>a.kind
	         AND ((o.status='running' AND (oa.kind='patch' OR o.started_at>?)) OR (o.status IN ('succeeded','failed') AND o.finished_at>?)
	           OR (oa.kind='patch' AND `+unsettledPatch+`))))
	   ORDER BY j.id`, endpointID, t, t, t-1800, t-restartGrace)
	if err != nil {
		return nil, err
	}
	var jobs []proto.Job
	exclusive := "" // the first of these kinds found; the others wait
	for rows.Next() {
		var j proto.Job
		var p string
		if err := rows.Scan(&j.ID, &j.Type, &p); err != nil {
			rows.Close()
			return nil, err
		}
		if j.Type == proto.JobPatch || j.Type == proto.JobUpdateAgent || j.Type == proto.JobReboot {
			if exclusive == "" {
				exclusive = j.Type
			}
			if j.Type != exclusive {
				continue
			}
		}
		j.Params = json.RawMessage(p)
		jobs = append(jobs, j)
	}
	rows.Close()
	for _, j := range jobs {
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status='running', started_at=? WHERE id=?`, t, j.ID); err != nil {
			return nil, err
		}
	}
	return jobs, tx.Commit()
}

func (s *Store) JobProgress(endpointID string, jobID int64, output string) error {
	_, err := s.db.Exec(`UPDATE jobs SET output=? WHERE id=? AND endpoint_id=? AND status='running'`, output, jobID, endpointID)
	return err
}

func (s *Store) JobResult(endpointID string, jobID int64, r proto.JobResult) error {
	status := proto.StatusFailed
	if r.Status == proto.StatusSucceeded {
		status = proto.StatusSucceeded
	}
	// A patch rollout job also records what the endpoint looked like before the
	// reboot that may follow, in the same statement so a rollout never sees the
	// one without the other. Once its health check is over the outcome stands.
	_, err := s.db.Exec(`UPDATE jobs SET status=?, output=?, result=?, finished_at=?,
	    health=CASE WHEN health='' THEN '' ELSE (SELECT json_set(jobs.health, '$.boot_time', coalesce(json_extract(e.info,'$.boot_time'),0),
	      '$.reboot_required', e.reboot_required) FROM endpoints e WHERE e.id=jobs.endpoint_id) END
	  WHERE id=? AND endpoint_id=? AND status IN ('running','failed') AND settled_at=0`,
		status, r.Output, string(r.Result), now(), jobID, endpointID)
	return err
}

func (s *Store) CancelAction(id int64) (int64, error) {
	res, err := s.db.Exec(`UPDATE jobs SET status='cancelled', finished_at=? WHERE action_id=? AND status IN ('queued','pending')`, now(), id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Housekeep expires stale jobs and prunes old data.
func (s *Store) Housekeep(metricRetention time.Duration) error {
	t := now()
	stmts := []struct {
		q    string
		args []any
	}{
		{`UPDATE jobs SET status='expired', finished_at=? WHERE status IN ('queued','pending') AND action_id IN (SELECT id FROM actions WHERE expires_at<=?
		    AND NOT (kind='patch' AND json_extract(params,'$.rollout') IS NOT NULL))`, []any{t, t}}, // patch rollouts do it themselves and say why
		// A job still running long after dispatch means the agent died mid-job.
		{`UPDATE jobs SET status='failed', finished_at=?, output=output || char(10) || '[server] no result received; timed out' WHERE status='running' AND started_at<? AND action_id IN (SELECT id FROM actions WHERE kind='sensor')`, []any{t, t - 900}},
		{`UPDATE jobs SET status='failed', finished_at=?, output=output || char(10) || '[server] no result received; timed out' WHERE status='running' AND started_at<?`, []any{t, t - 4*3600}},
		{`DELETE FROM metrics WHERE ts<?`, []any{t - int64(metricRetention.Seconds())}},
		{`DELETE FROM interface_metrics WHERE ts<?`, []any{t - int64(metricRetention.Seconds())}},
		{`DELETE FROM sessions WHERE expires_at<?`, []any{t}},
		{`DELETE FROM actions WHERE kind='sensor' AND created_at<?`, []any{t - 7*86400}},
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st.q, st.args...); err != nil {
			return err
		}
	}
	return s.pruneSoftware()
}
