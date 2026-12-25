package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"ranium/internal/proto"
)

// Patch rules keep updates from being installed: exclusions always, holds
// until an update has been known for some days. They are applied to patch jobs
// when those are built (applyPolicy), which for schedules is when they run, and
// again to jobs still queued whenever a rule or approval changes.
//
// The server decides which updates an endpoint may install and says why the
// others were left out. The agent enforces the same rules on what the package
// manager is about to do (proto.PatchPolicy), because the server knows neither
// what dependencies will be pulled in nor what was published since the last
// scan. Endpoints whose agent can't do that are left out of the deployment if
// any rule covers them. Windows is the exception: it installs exactly the
// update IDs in the job, so every agent version enforces the rules there.
const (
	ruleExclude = "exclude"
	ruleHold    = "hold"

	decExcluded = "excluded"
	decHeld     = "held"
	decApproved = "approved" // would be held, but someone approved this version

	// How long a version must have been missing from every endpoint's update
	// list before its first-seen time and approval are forgotten. A scan that
	// comes back empty by mistake must not restart the clock.
	seenKeep = 30 * 24 * time.Hour
)

type RuleSpec struct {
	Kind           string `json:"kind"`            // exclude | hold
	Pattern        string `json:"pattern"`         // package name with * wildcards, or KB1234567
	Days           int    `json:"days,omitempty"`  // hold: age at which updates may be installed
	SecurityExempt bool   `json:"security_exempt"` // hold: doesn't apply to security updates
	OS             string `json:"os,omitempty"`    // at most one of OS and Tag; neither is the whole fleet
	Tag            string `json:"tag,omitempty"`
	Note           string `json:"note,omitempty"`
}

type PatchRule struct {
	ID int64 `json:"id"`
	RuleSpec
	Label     string `json:"label"` // the rule in words
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

var (
	kbRe     = regexp.MustCompile(`^KB[0-9]{4,8}$`)
	kbLikeRe = regexp.MustCompile(`^(?:(?i:KB)([0-9]{4,8})|([0-9]{6,8}))$`)
)

// validate normalizes the rule and rejects what could not be enforced.
func (r *RuleSpec) validate() error {
	r.Pattern, r.Note = strings.TrimSpace(r.Pattern), strings.TrimSpace(r.Note)
	if m := kbLikeRe.FindStringSubmatch(r.Pattern); m != nil {
		r.Pattern = "KB" + m[1] + m[2]
	}
	if r.Pattern == "" {
		return reqError("enter a package name or KB number")
	}
	if !proto.ValidPattern(r.Pattern) {
		return reqError(fmt.Sprintf("invalid package name %q (letters, digits, . + _ - and * as a wildcard; max 100)", r.Pattern))
	}
	switch r.Kind {
	case ruleExclude:
		r.Days, r.SecurityExempt = 0, false
	case ruleHold:
		if r.Days < 1 || r.Days > 365 {
			return reqError("the hold must be between 1 and 365 days")
		}
	default:
		return reqError("a rule must exclude or hold updates")
	}
	if r.OS != "" && r.Tag != "" {
		return reqError("pick either an operating system or a tag")
	}
	if r.OS != "" && r.OS != "linux" && r.OS != "windows" && r.OS != proto.ConnRouterOS {
		return reqError("unknown operating system")
	}
	if r.Tag != "" && !tagRe.MatchString(r.Tag) {
		return reqError(fmt.Sprintf("invalid tag %q", r.Tag))
	}
	if len(r.Note) > 500 {
		return reqError("the note is too long")
	}
	return nil
}

func (r *RuleSpec) describe() string {
	what := r.Pattern
	if what == "*" {
		what = "all updates"
	}
	s := "Exclude " + what
	if r.Kind == ruleHold {
		s = fmt.Sprintf("Hold %s for %d days", what, r.Days)
		if r.Days == 1 {
			s = "Hold " + what + " for 1 day"
		}
		if r.SecurityExempt {
			s += " except security updates"
		}
	}
	switch {
	case r.Tag != "":
		s += " on endpoints tagged " + r.Tag
	case r.OS != "":
		s += " on " + strings.ToUpper(r.OS[:1]) + r.OS[1:] + " endpoints"
	}
	return s
}

// covers reports whether the rule can affect the endpoint at all.
func (r *RuleSpec) covers(e *Endpoint) bool {
	if kbRe.MatchString(r.Pattern) && e.Info.PkgManager != "windows" {
		return false // Linux has no KBs
	}
	return targetFilter{OS: r.OS, Tag: r.Tag}.match(e)
}

func (r *RuleSpec) matches(e *Endpoint, u proto.Update) bool {
	if e.Info.PkgManager != "windows" {
		return proto.MatchPattern(r.Pattern, u.ID)
	}
	if proto.MatchPattern(r.Pattern, u.Name) || proto.MatchPattern(r.Pattern, u.Title) {
		return true
	}
	for _, kb := range strings.Split(u.KB, ",") {
		if kb != "" && proto.MatchPattern(r.Pattern, "KB"+strings.TrimSpace(kb)) {
			return true
		}
	}
	return false
}

// Decision is what the rules say about one update on one endpoint. No decision
// means that no rule stands in its way.
type Decision struct {
	Kind      string `json:"kind"`
	RuleID    int64  `json:"rule_id"`
	Rule      string `json:"rule"`
	Note      string `json:"note,omitempty"`
	FirstSeen int64  `json:"first_seen,omitempty"` // held, approved
	Until     int64  `json:"until,omitempty"`      // held: when the hold ends
}

func (d *Decision) blocks() bool { return d != nil && d.Kind != decApproved }

type updateKey struct{ manager, id, version string }

// policy is a snapshot of the rules and what is needed to apply them.
type policy struct {
	rules    []*PatchRule
	seen     map[updateKey]int64
	approved map[updateKey]bool
	now      int64
}

func (p *policy) covers(e *Endpoint) bool {
	for _, r := range p.rules {
		if r.covers(e) {
			return true
		}
	}
	return false
}

// decide judges one update. An exclusion beats everything; an approval beats
// every hold; of several holds, the one that ends last counts. held reports
// whether a hold rule matches, even if it is over.
func (p *policy) decide(e *Endpoint, u proto.Update) (d *Decision, held bool) {
	key := updateKey{e.Info.PkgManager, u.ID, u.NewVersion}
	for _, r := range p.rules {
		if !r.covers(e) || !r.matches(e, u) || (r.SecurityExempt && u.Security) {
			continue
		}
		if r.Kind == ruleExclude {
			return &Decision{Kind: decExcluded, RuleID: r.ID, Rule: r.Label, Note: r.Note}, held
		}
		held = true
		first, ok := p.seen[key]
		if !ok {
			first = p.now // not recorded yet, so it can't be old enough
		}
		until := first + int64(r.Days)*86400
		if p.now < until && (d == nil || until > d.Until) {
			d = &Decision{Kind: decHeld, RuleID: r.ID, Rule: r.Label, Note: r.Note, FirstSeen: first, Until: until}
		}
	}
	if d != nil && p.approved[key] {
		d.Kind = decApproved
	}
	return d, held
}

var decisionRank = map[string]int{decExcluded: 3, decHeld: 2, decApproved: 1}

// decisions judges all of an endpoint's updates, by update ID. Where one ID is
// listed twice (two architectures) the stricter decision counts for both, since
// they can only be installed together.
func (p *policy) decisions(e *Endpoint) map[string]*Decision {
	out := map[string]*Decision{}
	if !p.covers(e) {
		return out
	}
	for _, u := range e.Updates {
		d, _ := p.decide(e, u)
		if d != nil && (out[u.ID] == nil || decisionRank[d.Kind] > decisionRank[out[u.ID].Kind]) {
			out[u.ID] = d
		}
	}
	return out
}

// --- what was left out ------------------------------------------------------

// LeftOut lists what patch rules kept out of an action.
type LeftOut struct {
	Updates []*LeftOutUpdate `json:"updates"`
	// Endpoints whose agent is too old to enforce the rules covering them.
	OldAgents []epRef `json:"old_agents"`
	// Routers and other devices that a deployment to many endpoints leaves out,
	// for another reason than patch rules.
	Devices []epRef `json:"devices,omitempty"`
	// Whether Devices were left out because updating them needs a restart.
	NoReboot bool `json:"no_reboot,omitempty"`
}

type LeftOutUpdate struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Decision
	Endpoints []epRef `json:"endpoints"`
}

func (l *LeftOut) empty() bool {
	return l == nil || len(l.Updates)+len(l.OldAgents)+len(l.Devices) == 0
}

func (l *LeftOut) add(e *Endpoint, u proto.Update, d *Decision) {
	ref := epRef{ID: e.ID, Hostname: e.Hostname}
	for _, x := range l.Updates {
		if x.ID != u.ID || x.Version != u.NewVersion || x.Kind != d.Kind || x.RuleID != d.RuleID {
			continue
		}
		for _, o := range x.Endpoints {
			if o.ID == e.ID {
				return
			}
		}
		x.Endpoints = append(x.Endpoints, ref)
		return
	}
	l.Updates = append(l.Updates, &LeftOutUpdate{ID: u.ID, Name: u.Name, Version: u.NewVersion, Decision: *d, Endpoints: []epRef{ref}})
}

// drop forgets what was recorded for an endpoint.
func (l *LeftOut) drop(endpointID string) {
	without := func(refs []epRef) []epRef {
		out := []epRef{}
		for _, r := range refs {
			if r.ID != endpointID {
				out = append(out, r)
			}
		}
		return out
	}
	l.OldAgents = without(l.OldAgents)
	ups := []*LeftOutUpdate{}
	for _, u := range l.Updates {
		if u.Endpoints = without(u.Endpoints); len(u.Endpoints) > 0 {
			ups = append(ups, u)
		}
	}
	l.Updates = ups
}

// String sums it up for error messages and job output.
func (l *LeftOut) String() string {
	var parts []string
	for i, u := range l.Updates {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("%d more update(s)", len(l.Updates)-i))
			break
		}
		s := u.Name + " is excluded"
		if u.Kind == decHeld {
			s = u.Name + " " + u.Version + " is held until " + time.Unix(u.Until, 0).UTC().Format("2 Jan 2006 15:04 UTC")
		}
		parts = append(parts, s+" by the rule “"+u.Rule+"”")
	}
	if n := len(l.OldAgents); n > 0 {
		parts = append(parts, fmt.Sprintf("%d endpoint(s) run an agent too old to enforce patch rules; update the agent first", n))
	}
	if n := len(l.Devices); n > 0 && l.NoReboot {
		parts = append(parts, fmt.Sprintf("%d device(s) always restart when they are updated, which this deployment doesn't allow", n))
	} else if n > 0 {
		parts = append(parts, fmt.Sprintf("%d device(s) are only updated when they are selected themselves", n))
	}
	return strings.Join(parts, "; ")
}

// --- applying rules to jobs -------------------------------------------------

// judged is the outcome of applying the rules to one job.
type judged struct {
	params   any  // new job params; the original ones if no rule covers the endpoint
	drop     bool // nothing may be installed
	oldAgent bool // because the agent can't enforce the rules
}

// judge applies the rules to one endpoint's job. Params this server version
// doesn't know about are kept. It can be repeated on a job that already has a
// policy: that starts over from the mode that was asked for.
func (p *policy) judge(e *Endpoint, params any, left *LeftOut) (judged, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return judged{}, err
	}
	raw := map[string]json.RawMessage{}
	var pp proto.PatchParams
	if err := json.Unmarshal(b, &raw); err != nil {
		return judged{}, err
	}
	if err := json.Unmarshal(b, &pp); err != nil {
		return judged{}, err
	}
	set := func(key string, v any) { raw[key] = json.RawMessage(mustJSON(v)) }
	mode := pp.Mode
	if pp.Policy != nil {
		mode = pp.Policy.Mode
	}
	if !p.covers(e) {
		if pp.Policy == nil {
			return judged{params: params}, nil
		}
		set("mode", mode)
		if mode != proto.PatchSelected {
			delete(raw, "packages")
		}
		delete(raw, "policy")
		return judged{params: raw}, nil
	}
	if e.Info.PkgManager != "windows" && e.Info.PatchPolicy < proto.PatchPolicyVersion {
		left.OldAgents = append(left.OldAgents, epRef{ID: e.ID, Hostname: e.Hostname})
		return judged{drop: true, oldAgent: true}, nil
	}

	pol := &proto.PatchPolicy{Mode: mode, Allowed: map[string]string{}}
	for _, r := range p.rules {
		switch {
		case !r.covers(e):
		case r.Kind == ruleExclude:
			pol.Exclude = append(pol.Exclude, r.Pattern)
		default:
			pol.Hold = append(pol.Hold, proto.HoldPolicy{Pattern: r.Pattern, SecurityExempt: r.SecurityExempt})
		}
	}
	wanted := map[string]bool{}
	for _, id := range pp.Packages {
		wanted[id] = true
	}
	decided := p.decisions(e)
	ids, done, blocked := []string{}, map[string]bool{}, false
	for _, u := range e.Updates {
		d := decided[u.ID]
		if _, held := p.decide(e, u); held && !d.blocks() {
			// Also for updates that aren't wanted: they may be dependencies.
			pol.Allowed[u.ID] = u.NewVersion
		}
		if (mode == proto.PatchSelected && !wanted[u.ID]) || (mode == proto.PatchSecurity && !u.Security) {
			continue
		}
		if d.blocks() {
			blocked = true
			left.add(e, u, d)
		} else if !done[u.ID] {
			done[u.ID] = true
			ids = append(ids, u.ID)
		}
	}
	if len(ids) == 0 && blocked {
		return judged{drop: true}, nil
	}
	set("mode", proto.PatchSelected)
	set("packages", ids)
	set("policy", pol)
	return judged{params: raw}, nil
}

// applyPolicy applies the patch rules to newly built patch jobs. It returns the
// jobs that still have something to install and what was left out, or nil if
// nothing was. Without rules the jobs are returned as they are.
func (s *Server) applyPolicy(targets []*Endpoint, jobs []JobSpec) ([]JobSpec, *LeftOut, error) {
	pol, err := s.st.loadPolicy()
	if err != nil || len(pol.rules) == 0 {
		return jobs, nil, err
	}
	byID := map[string]*Endpoint{}
	for _, e := range targets {
		byID[e.ID] = e
	}
	left := &LeftOut{Updates: []*LeftOutUpdate{}, OldAgents: []epRef{}}
	var out []JobSpec
	for _, j := range jobs {
		r, err := pol.judge(byID[j.EndpointID], j.Params, left)
		if err != nil {
			return nil, nil, err
		}
		if !r.drop {
			j.Params = r.params
			out = append(out, j)
		}
	}
	if left.empty() {
		left = nil
	}
	return out, left, nil
}

// recheckQueued applies the current rules to patch jobs that no endpoint has
// picked up yet. Jobs left with nothing to install are cancelled; endpoints and
// hand-picked updates that were already left out are not brought back.
func (s *Server) recheckQueued() error {
	pol, err := s.st.loadPolicy()
	if err != nil {
		return err
	}
	jobs, err := s.st.queuedPatchJobs()
	if err != nil || len(jobs) == 0 {
		return err
	}
	eps, err := s.st.Endpoints(0, true)
	if err != nil {
		return err
	}
	byID := map[string]*Endpoint{}
	for _, e := range eps {
		byID[e.ID] = e
	}
	lists := map[int64]*LeftOut{}
	for _, j := range jobs {
		e := byID[j.EndpointID]
		if e == nil {
			continue
		}
		list := lists[j.ActionID]
		if list == nil {
			if list, err = s.st.leftOut(j.ActionID); err != nil {
				return err
			}
			if list == nil {
				list = &LeftOut{Updates: []*LeftOutUpdate{}, OldAgents: []epRef{}}
			}
			lists[j.ActionID] = list
		}
		var p proto.PatchParams
		if json.Unmarshal(j.Params, &p) != nil {
			continue
		}
		if p.Policy != nil && p.Policy.Mode != proto.PatchSelected {
			list.drop(e.ID) // judged from scratch below
		}
		r, err := pol.judge(e, j.Params, list)
		if err != nil {
			return err
		}
		if r.drop {
			why := "[server] Cancelled: patch rules changed and leave nothing to install here."
			if r.oldAgent {
				why = "[server] Cancelled: patch rules changed, and this endpoint's agent is too old to enforce them. Update the agent first."
			}
			err = s.st.cancelQueued(j.ID, why)
		} else {
			err = s.st.setQueuedParams(j.ID, mustJSON(r.params))
		}
		if err != nil {
			return err
		}
	}
	for id, list := range lists {
		if err := s.st.saveLeftOut(id, list); err != nil {
			return err
		}
	}
	return nil
}

// --- store ------------------------------------------------------------------

func (s *Store) Rules() ([]*PatchRule, error) {
	rows, err := s.db.Query(`SELECT id, spec, created_by, created_at FROM patch_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PatchRule{}
	for rows.Next() {
		r := &PatchRule{}
		var spec string
		if err := rows.Scan(&r.ID, &spec, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		// An unreadable rule must not quietly stop applying.
		if err := json.Unmarshal([]byte(spec), &r.RuleSpec); err != nil {
			return nil, fmt.Errorf("patch rule %d: %w", r.ID, err)
		}
		r.Label = r.describe()
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveRule inserts a rule, or replaces the one with its ID.
func (s *Store) SaveRule(r *PatchRule) error {
	if r.ID == 0 {
		r.CreatedAt = now()
		res, err := s.db.Exec(`INSERT INTO patch_rules(spec,created_by,created_at) VALUES(?,?,?)`, mustJSON(r.RuleSpec), r.CreatedBy, r.CreatedAt)
		if err != nil {
			return err
		}
		r.ID, err = res.LastInsertId()
		return err
	}
	return s.db.QueryRow(`UPDATE patch_rules SET spec=? WHERE id=? RETURNING created_by, created_at`, mustJSON(r.RuleSpec), r.ID).Scan(&r.CreatedBy, &r.CreatedAt)
}

func (s *Store) DeleteRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM patch_rules WHERE id=?`, id)
	return err
}

func (s *Store) loadPolicy() (*policy, error) {
	rules, err := s.Rules()
	p := &policy{rules: rules, now: now(), seen: map[updateKey]int64{}, approved: map[updateKey]bool{}}
	if err != nil || len(rules) == 0 {
		return p, err
	}
	rows, err := s.db.Query(`SELECT s.pkg_manager, s.update_id, s.version, s.first_seen, a.created_at IS NOT NULL
	  FROM update_seen s LEFT JOIN patch_approvals a USING (pkg_manager, update_id, version)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k updateKey
		var first int64
		var approved bool
		if err := rows.Scan(&k.manager, &k.id, &k.version, &first, &approved); err != nil {
			return nil, err
		}
		p.seen[k] = first
		if approved {
			p.approved[k] = true
		}
	}
	return p, rows.Err()
}

// recordSeen notes the versions an endpoint reports. The first endpoint to
// report a version starts its clock for the whole fleet.
func (s *Store) recordSeen(endpointID string, updates []proto.Update) error {
	if len(updates) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var manager string
	if err := tx.QueryRow(`SELECT coalesce(json_extract(info,'$.pkg_manager'),'') FROM endpoints WHERE id=?`, endpointID).Scan(&manager); err != nil {
		return err
	}
	t := now()
	for _, u := range updates {
		if _, err := tx.Exec(`INSERT INTO update_seen(pkg_manager,update_id,version,first_seen,last_seen) VALUES(?,?,?,?,?)
		  ON CONFLICT DO UPDATE SET last_seen=excluded.last_seen`, manager, u.ID, u.NewVersion, t, t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// refreshSeen marks every update still on some endpoint's list as seen, so that
// endpoints that have been offline for long keep theirs. Versions that have no
// record yet, as in a database from before patch rules, count as first seen
// when the oldest scan listing them ran.
func (s *Store) refreshSeen() error {
	t := now()
	_, err := s.db.Exec(`INSERT INTO update_seen(pkg_manager,update_id,version,first_seen,last_seen)
	  SELECT coalesce(json_extract(e.info,'$.pkg_manager'),''), json_extract(u.value,'$.id'), coalesce(json_extract(u.value,'$.new_version'),''),
	    min(min(max(e.scanned_at, e.first_seen), ?1)), ?1
	  FROM endpoints e, json_each(e.updates) u WHERE json_extract(u.value,'$.id') IS NOT NULL GROUP BY 1, 2, 3
	  ON CONFLICT DO UPDATE SET last_seen=excluded.last_seen`, t)
	return err
}

func (s *Store) pruneSeen() error {
	if err := s.refreshSeen(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM update_seen WHERE last_seen<?`, now()-int64(seenKeep.Seconds())); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM patch_approvals WHERE (pkg_manager, update_id, version) NOT IN (SELECT pkg_manager, update_id, version FROM update_seen)`)
	return err
}

func (s *Server) maintainSeen(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.st.pruneSeen(); err != nil {
			log.Printf("patch rules: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Approve lets a version be installed although it is held. It reports false if
// no endpoint has reported that version.
func (s *Store) Approve(k updateKey, user string) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO patch_approvals(pkg_manager,update_id,version,created_by,created_at)
	  SELECT pkg_manager, update_id, version, ?, ? FROM update_seen WHERE pkg_manager=? AND update_id=? AND version=?
	  ON CONFLICT DO UPDATE SET created_by=created_by`, user, now(), k.manager, k.id, k.version)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) RevokeApproval(k updateKey) error {
	_, err := s.db.Exec(`DELETE FROM patch_approvals WHERE pkg_manager=? AND update_id=? AND version=?`, k.manager, k.id, k.version)
	return err
}

func (s *Store) saveLeftOut(actionID int64, l *LeftOut) error {
	if l.empty() {
		_, err := s.db.Exec(`DELETE FROM action_left_out WHERE action_id=?`, actionID)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO action_left_out(action_id,data) VALUES(?,?) ON CONFLICT DO UPDATE SET data=excluded.data`, actionID, mustJSON(l))
	return err
}

// leftOut returns nil if nothing was left out of the action.
func (s *Store) leftOut(actionID int64) (*LeftOut, error) {
	var data string
	err := s.db.QueryRow(`SELECT data FROM action_left_out WHERE action_id=?`, actionID).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	l := &LeftOut{}
	return l, json.Unmarshal([]byte(data), l)
}

func (s *Store) queuedPatchJobs() ([]*JobRow, error) {
	rows, err := s.db.Query(`SELECT j.id, j.action_id, j.endpoint_id, j.params FROM jobs j JOIN actions a ON a.id=j.action_id
	  WHERE a.kind=? AND j.status IN ('queued','pending') ORDER BY j.id`, proto.JobPatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*JobRow
	for rows.Next() {
		j := &JobRow{}
		var params string
		if err := rows.Scan(&j.ID, &j.ActionID, &j.EndpointID, &params); err != nil {
			return nil, err
		}
		j.Params = json.RawMessage(params)
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) setQueuedParams(jobID int64, params string) error {
	_, err := s.db.Exec(`UPDATE jobs SET params=? WHERE id=? AND status IN ('queued','pending')`, params, jobID)
	return err
}

func (s *Store) cancelQueued(jobID int64, why string) error {
	_, err := s.db.Exec(`UPDATE jobs SET status='cancelled', finished_at=?, output=? WHERE id=? AND status IN ('queued','pending')`, now(), why, jobID)
	return err
}

// --- console API ------------------------------------------------------------

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	pol, err := s.st.loadPolicy()
	if err != nil {
		serverError(w, err)
		return
	}
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}
	old := []epRef{}
	for _, e := range eps {
		if e.supports(proto.JobPatch) && e.Info.PkgManager != "windows" && e.Info.PatchPolicy < proto.PatchPolicyVersion && pol.covers(e) {
			old = append(old, epRef{ID: e.ID, Hostname: e.Hostname})
		}
	}
	sort.SliceStable(pol.rules, func(i, j int) bool { return pol.rules[i].Kind < pol.rules[j].Kind })
	writeJSON(w, map[string]any{"rules": pol.rules, "old_agents": old})
}

// changePolicy makes a change to rules or approvals and brings queued jobs in
// line with it.
func (s *Server) changePolicy(change func() error) error {
	s.polMu.Lock()
	defer s.polMu.Unlock()
	if err := change(); err != nil {
		return err
	}
	return s.recheckQueued()
}

// saveRule handles both create (POST) and replace (PUT with an id).
func (s *Server) saveRule(w http.ResponseWriter, r *http.Request) {
	rule := &PatchRule{CreatedBy: userOf(r)}
	if r.Method == http.MethodPut {
		var ok bool
		if rule.ID, ok = jobID(w, r); !ok {
			return
		}
		if rule.ID <= 0 {
			httpError(w, http.StatusNotFound, "rule not found")
			return
		}
	}
	if !readJSON(w, r, &rule.RuleSpec) {
		return
	}
	if err := rule.validate(); err != nil {
		actionError(w, err)
		return
	}
	rule.Label = rule.describe()
	if err := s.changePolicy(func() error { return s.st.SaveRule(rule) }); errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, rule)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := jobID(w, r)
	if !ok {
		return
	}
	if err := s.changePolicy(func() error { return s.st.DeleteRule(id) }); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

type approvalReq struct {
	PkgManager string   `json:"pkg_manager"`
	ID         string   `json:"id"`
	Versions   []string `json:"versions"` // Windows updates have none: [""]
}

func (s *Server) readApproval(w http.ResponseWriter, r *http.Request) ([]updateKey, bool) {
	var req approvalReq
	if !readJSON(w, r, &req) {
		return nil, false
	}
	if req.PkgManager == "" || req.ID == "" || len(req.Versions) == 0 || len(req.Versions) > 100 {
		httpError(w, http.StatusBadRequest, "name an update and its version")
		return nil, false
	}
	var keys []updateKey
	for _, v := range req.Versions {
		keys = append(keys, updateKey{req.PkgManager, req.ID, v})
	}
	return keys, true
}

func (s *Server) approveUpdate(w http.ResponseWriter, r *http.Request) {
	keys, ok := s.readApproval(w, r)
	if !ok {
		return
	}
	err := s.changePolicy(func() error {
		for _, k := range keys {
			known, err := s.st.Approve(k, userOf(r))
			if err != nil {
				return err
			}
			if !known {
				return reqError(fmt.Sprintf("no endpoint has reported %s %s", k.id, k.version))
			}
		}
		return nil
	})
	if err != nil {
		actionError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) revokeApproval(w http.ResponseWriter, r *http.Request) {
	keys, ok := s.readApproval(w, r)
	if !ok {
		return
	}
	if err := s.changePolicy(func() error {
		for _, k := range keys {
			if err := s.st.RevokeApproval(k); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// previewPatch tells the deploy dialog what an action would leave out.
func (s *Server) previewPatch(w http.ResponseWriter, r *http.Request) {
	var req createActionReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.Kind != proto.JobPatch {
		httpError(w, http.StatusBadRequest, "only patch deployments can be previewed")
		return
	}
	req.preview = true
	a, _, err := s.startAction(req, userOf(r))
	var re reqError
	if errors.As(err, &re) {
		writeJSON(w, map[string]any{"endpoints": 0, "message": re.Error()})
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{"endpoints": a.Total, "left_out": a.LeftOut})
}
