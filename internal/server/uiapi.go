package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ranium/internal/proto"
)

// onlineWindow is how recently an endpoint must have been seen to be online.
func (s *Server) onlineWindow() time.Duration { return 3*s.opt.CheckinInterval + 5*time.Second }

func (s *Server) onlineAfter() int64 { return time.Now().Add(-s.onlineWindow()).Unix() }

// --- dashboard --------------------------------------------------------------

type named struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type ranked struct {
	ID       string  `json:"id"`
	Hostname string  `json:"hostname"`
	Value    float64 `json:"value"`
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}
	out := struct {
		Total          int       `json:"total"`
		Online         int       `json:"online"`
		RebootRequired int       `json:"reboot_required"`
		NeedsUpdates   int       `json:"needs_updates"`
		NeedsSecurity  int       `json:"needs_security"`
		TotalUpdates   int       `json:"total_updates"`
		SecurityTotal  int       `json:"security_updates"`
		StaleScans     int       `json:"stale_scans"`
		ScanErrors     int       `json:"scan_errors"`
		Platforms      []named   `json:"platforms"`
		PkgManagers    []named   `json:"pkg_managers"`
		TopCPU         []ranked  `json:"top_cpu"`
		TopMem         []ranked  `json:"top_mem"`
		TopDisk        []ranked  `json:"top_disk"`
		RecentActions  []*Action `json:"recent_actions"`
		Misconfigured  int       `json:"misconfigured"`           // endpoints with critical or high findings
		ServerUpdate   string    `json:"server_update,omitempty"` // newer release of the server
	}{Total: len(eps), ServerUpdate: s.upd.available()}
	plat, pms := map[string]int{}, map[string]int{}
	var cpu, mem, disk []ranked
	stale := time.Now().Add(-24 * time.Hour).Unix()
	for _, e := range eps {
		if e.Online {
			out.Online++
			for _, r := range []struct {
				list  *[]ranked
				lacks string
				value float64
			}{{&cpu, proto.LacksCPU, e.Metrics.CPUPercent}, {&mem, proto.LacksMem, e.Metrics.MemPercent}, {&disk, proto.LacksDisks, e.Metrics.MaxDiskPercent()}} {
				if !slices.Contains(e.Metrics.Lacks, r.lacks) {
					*r.list = append(*r.list, ranked{e.ID, e.Hostname, r.value})
				}
			}
		}
		if e.RebootRequired {
			out.RebootRequired++
		}
		if e.UpdateCount > 0 {
			out.NeedsUpdates++
		}
		if e.SecurityCount > 0 {
			out.NeedsSecurity++
		}
		out.TotalUpdates += e.UpdateCount
		out.SecurityTotal += e.SecurityCount
		if e.ScannedAt < stale && e.supports(proto.JobScan) {
			out.StaleScans++
		}
		if e.ScanError != "" {
			out.ScanErrors++
		}
		plat[platformLabel(e.Info)]++
		if !e.isDevice() || e.Info.PkgManager != "" {
			pms[orDefault(e.Info.PkgManager, "unknown")]++
		}
	}
	out.Platforms, out.PkgManagers = sortNamed(plat), sortNamed(pms)
	out.TopCPU, out.TopMem, out.TopDisk = top(cpu, 5), top(mem, 5), top(disk, 5)
	if out.Misconfigured, err = s.st.misconfigured(); err != nil {
		serverError(w, err)
		return
	}
	if out.RecentActions, err = s.st.Actions(6, ""); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, out)
}

func platformLabel(i proto.SystemInfo) string {
	if i.Platform == "" {
		return "unknown"
	}
	p := i.Platform
	if len(p) > 0 && i.OS != "windows" {
		p = strings.ToUpper(p[:1]) + p[1:]
	}
	if i.OS == "windows" {
		return strings.TrimPrefix(p, "Microsoft ")
	}
	if v := strings.Split(i.PlatformVersion, "."); len(v) > 0 && v[0] != "" {
		if len(v) > 1 && (i.Platform == "ubuntu" || i.Platform == "alpine") {
			return p + " " + v[0] + "." + v[1]
		}
		return p + " " + v[0]
	}
	return p
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func sortNamed(m map[string]int) []named {
	out := make([]named, 0, len(m))
	for k, v := range m {
		out = append(out, named{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func top(rs []ranked, n int) []ranked {
	sort.Slice(rs, func(i, j int) bool { return rs[i].Value > rs[j].Value })
	if len(rs) > n {
		rs = rs[:n]
	}
	if rs == nil {
		rs = []ranked{}
	}
	return rs
}

// rangeParams turns ?range=<seconds> into (since, bucket) with ~120 points.
func rangeParams(r *http.Request) (int64, int64) {
	rng, _ := strconv.ParseInt(r.URL.Query().Get("range"), 10, 64)
	if rng <= 0 {
		rng = 3600
	}
	rng = min(rng, 30*86400)
	bucket := max(rng/120, 30)
	return time.Now().Unix() - rng, bucket
}

func (s *Server) fleetMetrics(w http.ResponseWriter, r *http.Request) {
	since, bucket := rangeParams(r)
	pts, err := s.st.MetricHistory("", since, bucket)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{"bucket": bucket, "points": pts})
}

// --- endpoints --------------------------------------------------------------

func (s *Server) listEndpoints(w http.ResponseWriter, r *http.Request) {
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}
	if eps == nil {
		eps = []*Endpoint{}
	}
	s.markAgentUpdates(eps...)
	writeJSON(w, eps)
}

func (s *Server) getEndpoint(w http.ResponseWriter, r *http.Request) {
	e, err := s.st.Endpoint(r.PathValue("id"), s.onlineAfter())
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "endpoint not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	if e.Updates == nil {
		e.Updates = []proto.Update{}
	}
	s.markAgentUpdates(e)
	pol, err := s.st.loadPolicy()
	if err != nil {
		serverError(w, err)
		return
	}
	e.UpdatePolicy = pol.decisions(e)
	writeJSON(w, e)
}

var tagRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,39}$`)

// patchEndpoint changes only the fields present in the request.
func (s *Server) patchEndpoint(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tags          *[]string `json:"tags"`
		NotifyOffline *bool     `json:"notify_offline"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Tags == nil && req.NotifyOffline == nil {
		httpError(w, http.StatusBadRequest, "nothing to change")
		return
	}
	id, out := r.PathValue("id"), map[string]any{}
	var err error
	if req.Tags != nil {
		seen := map[string]bool{}
		tags := []string{}
		for _, t := range *req.Tags {
			t = strings.TrimSpace(t)
			if t == "" || seen[t] {
				continue
			}
			if !tagRe.MatchString(t) {
				httpError(w, http.StatusBadRequest, fmt.Sprintf("invalid tag %q (letters, digits, _ . : - ; max 40)", t))
				return
			}
			seen[t] = true
			tags = append(tags, t)
		}
		sort.Strings(tags)
		out["tags"] = tags
		err = s.st.SetTags(id, tags)
	}
	if err == nil && req.NotifyOffline != nil {
		out["notify_offline"] = *req.NotifyOffline
		err = s.st.SetNotifyOffline([]string{id}, *req.NotifyOffline, time.Now())
	}
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "endpoint not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, out)
}

// patchEndpoints changes several endpoints at once: all of them, or none if
// the request is wrong about one.
func (s *Server) patchEndpoints(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EndpointIDs   []string `json:"endpoint_ids"`
		NotifyOffline *bool    `json:"notify_offline"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.EndpointIDs) == 0 {
		httpError(w, http.StatusBadRequest, "select at least one endpoint")
		return
	}
	if req.NotifyOffline == nil {
		httpError(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if err := s.st.SetNotifyOffline(req.EndpointIDs, *req.NotifyOffline, time.Now()); errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "one of these endpoints no longer exists; nothing was changed")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{"notify_offline": *req.NotifyOffline})
}

func (s *Server) deleteEndpoint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	e, err := s.st.Endpoint(id, 0)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError(w, err)
		return
	}
	if e != nil && e.isDevice() {
		// The connection would bring its only device right back.
		c, err := s.st.connection(e.ConnectionID)
		if err == nil && c.Type != proto.ConnUniFi {
			r.SetPathValue("id", c.ID)
			s.removeConnection(w, r)
			return
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			serverError(w, err)
			return
		}
	}
	if err := s.st.DeleteEndpoint(id); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) endpointMetrics(w http.ResponseWriter, r *http.Request) {
	since, bucket := rangeParams(r)
	pts, err := s.st.MetricHistory(r.PathValue("id"), since, bucket)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{"bucket": bucket, "points": pts})
}

func (s *Server) endpointJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.st.Jobs(0, r.PathValue("id"), 50, false)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, jobs)
}

// --- patches ----------------------------------------------------------------

type epRef struct {
	ID         string `json:"id"`
	Hostname   string `json:"hostname"`
	Current    string `json:"current_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`

	Policy *Decision `json:"policy,omitempty"` // what patch rules say about this update here
}

type patchGroup struct {
	Key        string  `json:"key"`
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Title      string  `json:"title,omitempty"`
	PkgManager string  `json:"pkg_manager"`
	Severity   string  `json:"severity"`
	Security   bool    `json:"security"`
	KB         string  `json:"kb,omitempty"`
	Endpoints  []epRef `json:"endpoints"`
}

var sevRank = map[string]int{"critical": 4, "important": 3, "moderate": 2, "low": 1}

func (s *Server) patches(w http.ResponseWriter, r *http.Request) {
	eps, err := s.st.Endpoints(s.onlineAfter(), true)
	if err != nil {
		serverError(w, err)
		return
	}
	pol, err := s.st.loadPolicy()
	if err != nil {
		serverError(w, err)
		return
	}
	groups := map[string]*patchGroup{}
	for _, e := range eps {
		if !e.supports(proto.JobPatch) {
			continue // its updates can't be deployed from here
		}
		decided := pol.decisions(e)
		for _, u := range e.Updates {
			key := e.Info.PkgManager + ":" + u.ID
			g := groups[key]
			if g == nil {
				g = &patchGroup{Key: key, ID: u.ID, Name: u.Name, Title: u.Title, PkgManager: e.Info.PkgManager, Severity: u.Severity, KB: u.KB}
				groups[key] = g
			}
			g.Security = g.Security || u.Security
			if sevRank[u.Severity] > sevRank[g.Severity] {
				g.Severity = u.Severity
			}
			g.Endpoints = append(g.Endpoints, epRef{e.ID, e.Hostname, u.CurrentVersion, u.NewVersion, decided[u.ID]})
		}
	}
	out := make([]*patchGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Security != b.Security {
			return a.Security
		}
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		if len(a.Endpoints) != len(b.Endpoints) {
			return len(a.Endpoints) > len(b.Endpoints)
		}
		return a.Name < b.Name
	})
	writeJSON(w, out)
}

func (s *Server) sensors(w http.ResponseWriter, r *http.Request) { writeJSON(w, proto.Sensors) }

// --- actions ----------------------------------------------------------------

type targetFilter struct {
	OS         string `json:"os,omitempty"`
	PkgManager string `json:"pkg_manager,omitempty"`
	Tag        string `json:"tag,omitempty"`
	Query      string `json:"query,omitempty"` // hostname / IP substring
	OnlineOnly bool   `json:"online_only,omitempty"`
}

func (f targetFilter) match(e *Endpoint) bool {
	if f.OS != "" && !strings.EqualFold(e.Info.OS, f.OS) {
		return false
	}
	if f.PkgManager != "" && e.Info.PkgManager != f.PkgManager {
		return false
	}
	if f.Tag != "" {
		found := false
		for _, t := range e.Tags {
			found = found || t == f.Tag
		}
		if !found {
			return false
		}
	}
	if f.OnlineOnly && !e.Online {
		return false
	}
	if q := strings.ToLower(f.Query); q != "" {
		hay := strings.ToLower(e.Hostname + " " + strings.Join(e.Info.IPs, " ") + " " + e.Info.Platform)
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

func (f targetFilter) describe() string {
	var parts []string
	if f.OS != "" {
		parts = append(parts, "os="+f.OS)
	}
	if f.PkgManager != "" {
		parts = append(parts, "pkg="+f.PkgManager)
	}
	if f.Tag != "" {
		parts = append(parts, "tag="+f.Tag)
	}
	if f.Query != "" {
		parts = append(parts, fmt.Sprintf("matches %q", f.Query))
	}
	if f.OnlineOnly {
		parts = append(parts, "online")
	}
	if len(parts) == 0 {
		return "All endpoints"
	}
	return "Endpoints where " + strings.Join(parts, ", ")
}

type createActionReq struct {
	Kind           string          `json:"kind"`
	Name           string          `json:"name"`
	Params         json.RawMessage `json:"params"`
	EndpointIDs    []string        `json:"endpoint_ids"`
	Filter         targetFilter    `json:"filter"`
	ScheduledAt    int64           `json:"scheduled_at"`
	ExpiresMinutes int             `json:"expires_minutes"`

	// Set by schedules only.
	expiresAt  int64 // absolute expiry
	onlineOnly bool  // leave out offline endpoints, also from EndpointIDs
	skipBusy   bool  // leave out endpoints still working on an earlier action of this kind

	preview bool // work out the action without starting it
}

func (s *Server) createAction(w http.ResponseWriter, r *http.Request) {
	var req createActionReq
	if !readJSON(w, r, &req) {
		return
	}
	a, skipped, err := s.startAction(req, userOf(r))
	if err != nil {
		actionError(w, err)
		return
	}
	writeJSON(w, map[string]any{"action": a, "skipped": skipped})
}

// reqError is a problem with the request itself, worded for the user.
type reqError string

func (e reqError) Error() string { return string(e) }

func actionError(w http.ResponseWriter, err error) {
	var re reqError
	if errors.As(err, &re) {
		httpError(w, http.StatusBadRequest, re.Error())
		return
	}
	serverError(w, err)
}

// checkPatchParams validates patch params and fills in defaults.
func checkPatchParams(p *proto.PatchParams) error {
	p.Policy = nil // only applyPolicy sets it
	switch p.Reboot {
	case "":
		p.Reboot = proto.RebootNever
	case proto.RebootNever, proto.RebootIfRequired, proto.RebootAlways:
	default:
		return reqError("invalid reboot policy")
	}
	switch p.Mode {
	case proto.PatchAll, proto.PatchSecurity:
		p.Packages = nil
	case proto.PatchSelected:
		if len(p.Packages) == 0 {
			return reqError("select at least one update")
		}
	default:
		return reqError("invalid patch mode")
	}
	return nil
}

// startAction resolves the request's targets, creates the action and wakes the
// endpoints. It also returns how many targets were skipped. Errors of type
// reqError mean there was nothing to start.
func (s *Server) startAction(req createActionReq, user string) (*Action, int, error) {
	eps, err := s.st.Endpoints(s.onlineAfter(), req.Kind == proto.JobPatch)
	if err != nil {
		return nil, 0, err
	}
	if req.Kind == proto.JobPatch {
		// Keep rules from changing between judging the updates and queuing the jobs.
		s.polMu.Lock()
		defer s.polMu.Unlock()
	}
	var targets []*Endpoint
	target := req.Filter.describe()
	if len(req.EndpointIDs) > 0 {
		want := map[string]bool{}
		for _, id := range req.EndpointIDs {
			want[id] = true
		}
		for _, e := range eps {
			if want[e.ID] {
				targets = append(targets, e)
			}
		}
		target = fmt.Sprintf("%d selected endpoint(s)", len(targets))
		if len(targets) == 1 {
			target = targets[0].Hostname
		}
	} else {
		for _, e := range eps {
			if req.Filter.match(e) {
				targets = append(targets, e)
			}
		}
	}

	// Not everything works on every device. And restarting or updating a router
	// cuts off what is behind it: that takes choosing it, not "all endpoints".
	unable, devicesOut := 0, []epRef{}
	chosen := len(req.EndpointIDs) > 0 || req.Filter.OS != "" || req.Filter.PkgManager != ""
	targets = slices.DeleteFunc(targets, func(e *Endpoint) bool {
		if !e.supports(req.Kind) {
			if req.Kind != proto.JobUpdateAgent { // nobody expects devices to have an agent
				unable++
			}
			return true
		}
		if e.isDevice() && !chosen && (req.Kind == proto.JobReboot || req.Kind == proto.JobPatch && e.UpdateCount > 0) {
			devicesOut = append(devicesOut, epRef{ID: e.ID, Hostname: e.Hostname})
			return true
		}
		return false
	})

	expires := map[string]int{proto.JobSensor: 10, proto.JobScan: 60, proto.JobReboot: 60, proto.JobPatch: 24 * 60, proto.JobUpdateAgent: 24 * 60, proto.JobHardening: 60}[req.Kind]
	if req.ExpiresMinutes > 0 {
		expires = min(req.ExpiresMinutes, 30*24*60)
	}
	if req.onlineOnly {
		targets = slices.DeleteFunc(targets, func(e *Endpoint) bool { return !e.Online })
	}
	busy := 0
	if req.skipBusy {
		b, err := s.st.BusyEndpoints(req.Kind)
		if err != nil {
			return nil, 0, err
		}
		free := targets[:0]
		for _, e := range targets {
			if b[e.ID] {
				busy++
				continue
			}
			free = append(free, e)
		}
		targets = free
	}
	var jobs []JobSpec
	var params any
	skipped := 0
	label := ""
	var leftOut *LeftOut

	switch req.Kind {
	case proto.JobScan:
		label = "Scan for updates"
		for _, e := range targets {
			jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: struct{}{}})
		}
		params = struct{}{}
	case proto.JobHardening:
		label = "Check configuration"
		for _, e := range targets {
			if e.Info.Hardening == 0 {
				skipped++ // the agent is too old
				continue
			}
			jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: struct{}{}})
		}
		params = struct{}{}
	case proto.JobReboot:
		label = "Reboot"
		for _, e := range targets {
			jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: struct{}{}})
		}
		params = struct{}{}
	case proto.JobSensor:
		var p proto.SensorParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, 0, reqError("invalid params")
		}
		def, ok := proto.SensorByName(p.Sensor)
		if !ok {
			return nil, 0, reqError("unknown sensor")
		}
		p.Arg = strings.TrimSpace(p.Arg)
		if def.ArgLabel != "" && p.Arg == "" {
			return nil, 0, reqError(def.ArgLabel + " is required")
		}
		if def.ArgLabel == "" {
			p.Arg = ""
		}
		label = "Get " + def.Label
		if p.Arg != "" {
			label += fmt.Sprintf(" %q", p.Arg)
		}
		for _, e := range targets {
			jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: p})
		}
		params = p
	case proto.JobPatch:
		var p proto.PatchParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, 0, reqError("invalid params")
		}
		if err := checkPatchParams(&p); err != nil {
			return nil, 0, err
		}
		noReboot := false
		if p.Reboot == proto.RebootNever {
			targets = slices.DeleteFunc(targets, func(e *Endpoint) bool {
				if !e.isDevice() || e.UpdateCount == 0 {
					return false
				}
				devicesOut, noReboot = append(devicesOut, epRef{ID: e.ID, Hostname: e.Hostname}), true
				return true
			})
		}
		switch p.Mode {
		case proto.PatchAll, proto.PatchSecurity:
			label = map[string]string{proto.PatchAll: "Install all updates", proto.PatchSecurity: "Install security updates"}[p.Mode]
			for _, e := range targets {
				// Only target endpoints that the last scan says need something.
				if (p.Mode == proto.PatchAll && e.UpdateCount == 0) || (p.Mode == proto.PatchSecurity && e.SecurityCount == 0) {
					skipped++
					continue
				}
				jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: p})
			}
		case proto.PatchSelected:
			want := map[string]bool{}
			for _, id := range p.Packages {
				want[id] = true
			}
			for _, e := range targets {
				// Each endpoint gets only the selected updates applicable to it.
				var ids []string
				for _, u := range e.Updates {
					if want[u.ID] {
						ids = append(ids, u.ID)
					}
				}
				if len(ids) == 0 {
					skipped++
					continue
				}
				jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: proto.PatchParams{Mode: p.Mode, Packages: ids, Reboot: p.Reboot}})
			}
			label = fmt.Sprintf("Install %d selected update(s)", len(p.Packages))
			if len(p.Packages) <= 3 {
				label = "Install " + strings.Join(p.Packages, ", ")
			}
		}
		if p.Reboot != proto.RebootNever {
			label += " (reboot: " + strings.ReplaceAll(p.Reboot, "_", " ") + ")"
		}
		// Before planning waves, so that they only count jobs that remain.
		if jobs, leftOut, err = s.applyPolicy(targets, jobs); err != nil {
			return nil, 0, err
		}
		if len(devicesOut) > 0 {
			if leftOut == nil {
				leftOut = &LeftOut{Updates: []*LeftOutUpdate{}, OldAgents: []epRef{}}
			}
			leftOut.Devices, leftOut.NoReboot = devicesOut, noReboot
		}
		ro, err := patchRolloutParam(req.Params)
		if err != nil {
			return nil, 0, err
		}
		params = patchActionParams{p, ro}
		if ro != nil && len(jobs) > 0 {
			if err := planPatchRollout(ro, jobs, targets, busy, leftOut); err != nil {
				return nil, 0, err
			}
			label += fmt.Sprintf(" (waves of %d)", ro.BatchSize)
			if req.ExpiresMinutes <= 0 {
				expires = patchRolloutMinutes(ro, len(jobs))
			}
		}
	case proto.JobUpdateAgent:
		label = "Update agent"
		bins := s.agentBinaries()
		missing := 0
		for _, e := range targets {
			b, ok := bins[agentFileFor(e)]
			switch {
			case !ok:
				missing++
				skipped++
			case e.Info.AgentSHA256 == b.SHA256:
				skipped++ // already runs this build
			default:
				jobs = append(jobs, JobSpec{EndpointID: e.ID, Params: proto.UpdateAgentParams{File: b.Name, SHA256: b.SHA256}})
			}
		}
		if len(jobs) == 0 && missing > 0 {
			return nil, 0, reqError(fmt.Sprintf("no agent binary for %d targeted endpoint(s) in %s", missing, filepath.Clean(s.opt.AgentsDir)))
		}
		params = struct{}{}
		var p struct {
			Rollout *proto.RolloutParams `json:"rollout"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) != nil {
			return nil, 0, reqError("invalid params")
		}
		// Waves only make sense when there is more than one wave.
		if ro := p.Rollout; ro != nil && ro.BatchSize >= 1 && ro.BatchSize < len(jobs) {
			ro.MaxFailures = min(max(ro.MaxFailures, 1), len(jobs))
			for i := range jobs {
				jobs[i].Pending = true // the rollout loop releases them in waves
			}
			params = map[string]any{"rollout": ro}
			label = fmt.Sprintf("Update agent (waves of %d)", ro.BatchSize)
			expires = 7 * 24 * 60
			if req.ExpiresMinutes > 0 {
				expires = min(req.ExpiresMinutes, 30*24*60)
			}
		}
	default:
		return nil, 0, reqError("unknown action kind")
	}

	if len(jobs) == 0 {
		msg := "no endpoints match the target"
		if skipped > 0 && req.Kind == proto.JobUpdateAgent {
			msg = fmt.Sprintf("all %d targeted agent(s) are up to date", skipped)
		} else if skipped > 0 && req.Kind == proto.JobHardening {
			msg = fmt.Sprintf("the agents of all %d targeted endpoint(s) are too old to check the configuration: update them first", skipped)
		} else if skipped > 0 {
			msg = fmt.Sprintf("none of the %d targeted endpoint(s) need these updates", skipped)
		}
		if unable > 0 && len(targets) == 0 {
			msg = fmt.Sprintf("this isn't possible on the %d targeted device(s): they don't support it, or their connection is read-only", unable)
		}
		if leftOut != nil && len(leftOut.Updates)+len(leftOut.OldAgents) > 0 {
			msg = "patch rules leave nothing to install: " + leftOut.String()
		} else if leftOut != nil {
			msg = "nothing to install: " + leftOut.String()
		}
		if busy > 0 {
			msg += fmt.Sprintf("; %d endpoint(s) still have an earlier one in progress", busy)
			if len(targets) == 0 {
				msg = fmt.Sprintf("an earlier one is still in progress on %d endpoint(s)", busy)
			}
		}
		return nil, 0, reqError(msg)
	}
	a := &Action{
		Kind: req.Kind, Name: orDefault(strings.TrimSpace(req.Name), label), Params: json.RawMessage(mustJSON(params)),
		Target: target, CreatedBy: user, NotBefore: req.ScheduledAt,
	}
	start := max(req.ScheduledAt, time.Now().Unix())
	a.ExpiresAt = start + int64(expires)*60
	if req.expiresAt > 0 {
		a.ExpiresAt = req.expiresAt
	}
	a.LeftOut = leftOut
	if req.preview {
		a.Total = len(jobs)
		return a, skipped + busy + unable, nil
	}
	if err := s.st.CreateAction(a, jobs); err != nil {
		return nil, 0, err
	}
	if err := s.st.saveLeftOut(a.ID, leftOut); err != nil {
		return nil, 0, err
	}
	for _, j := range jobs {
		if !j.Pending {
			s.wake(j.EndpointID)
		}
	}
	if _, ok := rolloutOf(a.Params); ok && a.NotBefore <= time.Now().Unix() {
		// Start the first wave now rather than on the next tick.
		if woken, err := s.st.AdvanceRollout(a.ID, s.onlineAfter()); err == nil {
			for _, ep := range woken {
				s.wake(ep)
			}
			if fresh, err := s.st.Action(a.ID); err == nil {
				a.Note = fresh.Note
			}
		}
	}
	return a, skipped + busy + unable, nil
}

func actionID(w http.ResponseWriter, r *http.Request) (int64, bool) { return jobID(w, r) }

func (s *Server) listActions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	acts, err := s.st.Actions(limit, r.URL.Query().Get("kind"))
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, acts)
}

func (s *Server) getAction(w http.ResponseWriter, r *http.Request) {
	id, ok := actionID(w, r)
	if !ok {
		return
	}
	a, err := s.st.Action(id)
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "action not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	jobs, err := s.st.Jobs(id, "", 10000, false)
	if err != nil {
		serverError(w, err)
		return
	}
	for _, j := range jobs {
		a.Counts[j.Status]++
		a.Total++
	}
	if a.LeftOut, err = s.st.leftOut(id); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{"action": a, "jobs": jobs})
}

func (s *Server) cancelAction(w http.ResponseWriter, r *http.Request) {
	id, ok := actionID(w, r)
	if !ok {
		return
	}
	n, err := s.st.CancelAction(id)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]int64{"cancelled": n})
}

type answerRow struct {
	Value     string  `json:"value"`
	Count     int     `json:"count"`
	Endpoints []epRef `json:"endpoints"`
}

// actionAnswers aggregates sensor results: identical values are grouped.
func (s *Server) actionAnswers(w http.ResponseWriter, r *http.Request) {
	id, ok := actionID(w, r)
	if !ok {
		return
	}
	a, err := s.st.Action(id)
	if err != nil {
		httpError(w, http.StatusNotFound, "action not found")
		return
	}
	jobs, err := s.st.Jobs(id, "", 100000, true)
	if err != nil {
		serverError(w, err)
		return
	}
	groups := map[string]*answerRow{}
	type failure struct {
		epRef
		Error string `json:"error"`
	}
	var errs []failure
	answered, pending := 0, 0
	for _, j := range jobs {
		ref := epRef{ID: j.EndpointID, Hostname: j.Hostname}
		switch j.Status {
		case proto.StatusSucceeded:
			answered++
			var res proto.SensorResult
			_ = json.Unmarshal(j.Result, &res)
			for _, v := range res.Rows {
				g := groups[v]
				if g == nil {
					g = &answerRow{Value: v}
					groups[v] = g
				}
				g.Count++
				g.Endpoints = append(g.Endpoints, ref)
			}
		case proto.StatusFailed:
			answered++
			msg := strings.TrimSpace(j.Output)
			if i := strings.LastIndex(msg, "ERROR: "); i >= 0 {
				msg = msg[i+7:]
			}
			errs = append(errs, failure{ref, msg})
		case proto.StatusQueued, proto.StatusRunning:
			pending++
		}
	}
	rows := make([]*answerRow, 0, len(groups))
	for _, g := range groups {
		rows = append(rows, g)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Value < rows[j].Value
	})
	if errs == nil {
		errs = []failure{}
	}
	writeJSON(w, map[string]any{"action": a, "total": len(jobs), "answered": answered, "pending": pending, "rows": rows, "errors": errs})
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	id, ok := jobID(w, r)
	if !ok {
		return
	}
	j, err := s.st.Job(id)
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "job not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, j)
}

// --- settings ---------------------------------------------------------------

func (s *Server) publicURL(r *http.Request) string {
	if s.opt.PublicURL != "" {
		return strings.TrimRight(s.opt.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) availableAgents() []string {
	var out []string
	entries, _ := os.ReadDir(s.opt.AgentsDir)
	for _, e := range entries {
		if agentFileRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// outdatedAgents counts endpoints that would get a different agent binary.
func (s *Server) outdatedAgents() int {
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		return 0
	}
	s.markAgentUpdates(eps...)
	n := 0
	for _, e := range eps {
		if e.AgentUpdate {
			n++
		}
	}
	return n
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	tok, _ := s.st.Setting("enroll_token")
	u := s.publicURL(r)
	notifications, err := s.notifyView()
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{
		"notifications":    notifications,
		"enroll_token":     tok,
		"server_url":       u,
		"checkin_interval": int(s.opt.CheckinInterval.Seconds()),
		"agents":           s.availableAgents(),
		"outdated_agents":  s.outdatedAgents(),
		"agents_dir":       filepath.Clean(s.opt.AgentsDir),
		"install": map[string]string{
			"linux":      fmt.Sprintf("curl -fsSL %s/install.sh | sudo sh -s -- %s", u, tok),
			"linux_wget": fmt.Sprintf("wget -qO- %s/install.sh | sh -s -- %s", u, tok),
			"windows":    fmt.Sprintf("& ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing '%s/install.ps1').Content)) -Token '%s'", u, tok),
		},
	})
}

func (s *Server) rotateEnrollToken(w http.ResponseWriter, r *http.Request) {
	if err := s.st.SetSetting("enroll_token", randToken(16)); err != nil {
		serverError(w, err)
		return
	}
	s.getSettings(w, r)
}
