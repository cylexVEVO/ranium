package server

import (
	"cmp"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
)

func (s *Server) openAdvisories() error {
	on, err := s.st.Setting(advisoriesSetting)
	if err != nil || on != "on" {
		return err
	}
	return s.adv.open()
}

// severityCounts maps names to numbers, for JSON.
func severityCounts(n [sevCount]int) map[string]int {
	out := make(map[string]int, sevCount)
	for i, name := range sevNames {
		out[name] = n[i]
	}
	return out
}

// vulnQuery is what the CVE lists can be filtered by.
type vulnQuery struct {
	words    []string
	severity string
	fixable  bool
}

func parseVulnQuery(r *http.Request) vulnQuery {
	q := r.URL.Query()
	return vulnQuery{parseSoftwareQuery(q.Get("q")), q.Get("severity"), q.Get("fixable") != ""}
}

func (q vulnQuery) match(sev uint8, fixable bool, cve string, packages ...string) bool {
	if q.severity != "" && sevNames[sev] != q.severity || q.fixable && !fixable {
		return false
	}
	for _, w := range q.words {
		if !strings.Contains(strings.ToLower(cve), w) && !slices.ContainsFunc(packages, func(p string) bool { return strings.Contains(strings.ToLower(p), w) }) {
			return false
		}
	}
	return true
}

type vulnItem struct {
	ID        string   `json:"id"`
	Severity  string   `json:"severity"`
	Packages  []string `json:"packages"`
	Endpoints int      `json:"endpoints"`
	Fixable   bool     `json:"fixable"`
	Summary   string   `json:"summary,omitempty"`
}

type vulnCoverage struct {
	Label string `json:"label"`
	coverage
	Endpoints int `json:"endpoints"`
}

const maxListedPackages = 5

// listVulns lists the CVEs of the whole fleet, worst first, together with
// what this list can't tell.
func (s *Server) listVulns(w http.ResponseWriter, r *http.Request) {
	eps, err := s.softwareRefs()
	if err != nil {
		serverError(w, err)
		return
	}
	enabled, rep := s.adv.handle() != nil, s.vulns.current()
	if !enabled || rep == nil {
		writeJSON(w, map[string]any{"enabled": enabled, "ready": false})
		return
	}
	q := parseVulnQuery(r)
	offset, limit := pageParams(r)
	var counts [sevCount]int
	var hits []*reportCVE
	for _, c := range rep.cves {
		if q := (vulnQuery{q.words, "", q.fixable}); q.match(c.severity, c.fixable, c.id, c.packages...) {
			counts[c.severity]++
		}
		if q.match(c.severity, c.fixable, c.id, c.packages...) {
			hits = append(hits, c)
		}
	}
	items := []vulnItem{}
	for _, c := range page(hits, offset, limit) {
		items = append(items, vulnItem{ID: c.id, Severity: sevNames[c.severity], Packages: c.packages[:min(maxListedPackages, len(c.packages))],
			Endpoints: c.endpoints, Fixable: c.fixable, Summary: s.vulns.summary(c.record)})
	}

	type key struct {
		label string
		coverage
	}
	groups := map[key]int{}
	for id := range eps {
		if h := rep.hosts[id]; h != nil {
			groups[key{h.label, h.coverage}]++
		} else {
			groups[key{"No software reported", coverage{coverNoSoftware, "These run an agent from before the software inventory, or haven't sent it yet."}}]++
		}
	}
	cover := []vulnCoverage{}
	for k, n := range groups {
		cover = append(cover, vulnCoverage{k.label, k.coverage, n})
	}
	slices.SortFunc(cover, func(a, b vulnCoverage) int {
		return cmp.Or(cmp.Compare(b.Endpoints, a.Endpoints), cmp.Compare(a.Label, b.Label))
	})
	writeJSON(w, map[string]any{"enabled": true, "ready": true, "total": len(hits), "items": items, "counts": severityCounts(counts), "coverage": cover})
}

// summary reads a record's description. It is only needed for what is on
// screen, so it isn't kept in memory.
func (m *vulnMatcher) summary(record int64) (text string) {
	if db := m.adv.handle(); db != nil {
		_ = db.QueryRow(`SELECT summary FROM records WHERE id=?`, record).Scan(&text)
	}
	return text
}

// vulnAffected is one installed version. Packages that are built and fixed
// together are listed together.
type vulnAffected struct {
	Distribution string        `json:"distribution"`
	Advisory     string        `json:"advisory"`
	URL          string        `json:"url"`
	Severity     string        `json:"severity"`
	Packages     []string      `json:"packages"` // installed ones
	Version      string        `json:"version"`
	Module       string        `json:"module,omitempty"`
	Fixed        string        `json:"fixed"`
	Pro          bool          `json:"pro"`
	Endpoints    []softwareRef `json:"endpoints"`
}

// addNames merges sorted lists.
func addNames(to, more []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(append(slices.Clip(to), more...))))
}

// vulnDetail lists the installed versions a CVE affects, and where they are.
func (s *Server) vulnDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("cve")
	refs, err := s.softwareRefs()
	if err != nil {
		serverError(w, err)
		return
	}
	rep := s.vulns.current()
	if rep == nil {
		httpError(w, http.StatusNotFound, "CVE matching is turned off, or hasn't run yet")
		return
	}
	i := slices.IndexFunc(rep.cves, func(c *reportCVE) bool { return c.id == id })
	if i < 0 {
		httpError(w, http.StatusNotFound, "No covered endpoint is known to be affected by this")
		return
	}
	c := rep.cves[i]
	type key struct {
		source                                *advisorySource
		release, version, module, fixed, host string
		record                                int64
	}
	rows := map[key]*vulnAffected{}
	for _, t := range rep.targets {
		for _, f := range t.findings {
			if f.cve != c.cveInfo {
				continue
			}
			k := key{t.source, t.release, t.version, t.module, f.fixed, fmt.Sprint(t.hosts), f.record}
			a := rows[k]
			if a == nil {
				a = &vulnAffected{Distribution: t.source.label + " " + t.release, Severity: sevNames[f.severity], Version: t.version, Module: t.module, Fixed: f.fixed, Pro: f.pro}
				a.Advisory, a.URL = s.vulns.advisoryLink(t.source, f, t.release)
				t.hosts.each(func(i int) {
					if ref, ok := refs[rep.slots[i]]; ok {
						a.Endpoints = append(a.Endpoints, ref)
					}
				})
				sortRefs(a.Endpoints)
				rows[k] = a
			}
			a.Packages = addNames(a.Packages, t.names)
		}
	}
	affected := []*vulnAffected{}
	for _, a := range rows {
		if len(a.Endpoints) > 0 {
			affected = append(affected, a)
		}
	}
	slices.SortFunc(affected, func(a, b *vulnAffected) int {
		return cmp.Or(cmp.Compare(a.Distribution, b.Distribution), cmp.Compare(a.Packages[0], b.Packages[0]), cmp.Compare(len(b.Endpoints), len(a.Endpoints)), cmp.Compare(a.Version, b.Version))
	})
	writeJSON(w, map[string]any{"id": c.id, "severity": sevNames[c.severity], "summary": s.vulns.summary(c.record), "endpoints": c.endpoints, "affected": affected})
}

func (m *vulnMatcher) advisoryLink(src *advisorySource, f finding, release string) (name, link string) {
	if db := m.adv.handle(); db != nil {
		_ = db.QueryRow(`SELECT name FROM records WHERE id=?`, f.record).Scan(&name)
	}
	name = strings.TrimSuffix(name, ".json")
	return name, src.link(name, f.cve.id, release)
}

type endpointVuln struct {
	ID       string              `json:"id"`
	Severity string              `json:"severity"`
	Affected []*endpointAffected `json:"affected"`

	severity uint8
	fixable  bool
}

type endpointAffected struct {
	Packages []string `json:"packages"`
	Version  string   `json:"version"`
	Fixed    string   `json:"fixed"`
	Pro      bool     `json:"pro"`

	names []string // to search in
}

// endpointVulns lists one endpoint's CVEs, or says why they aren't known.
func (s *Server) endpointVulns(w http.ResponseWriter, r *http.Request) {
	q := parseVulnQuery(r)
	offset, limit := pageParams(r)
	out := struct {
		Enabled bool `json:"enabled"`
		Ready   bool `json:"ready"`
		coverage
		Label     string          `json:"label"`
		Counts    map[string]int  `json:"counts"`
		CVEs      int             `json:"cves"`
		Fixable   int             `json:"fixable"`
		Uncovered int             `json:"uncovered"` // packages the advisories don't cover
		Total     int             `json:"total"`
		Items     []*endpointVuln `json:"items"`
	}{Enabled: s.adv.handle() != nil, Items: []*endpointVuln{}}
	rep := s.vulns.current()
	if !out.Enabled || rep == nil {
		writeJSON(w, out)
		return
	}
	out.Ready = true
	h := rep.hosts[r.PathValue("id")]
	if h == nil {
		out.coverage = coverage{coverNoSoftware, "The endpoint hasn't reported its software yet. An older agent needs updating first."}
		writeJSON(w, out)
		return
	}
	out.coverage, out.Label, out.Counts, out.Fixable, out.Uncovered = h.coverage, h.label, severityCounts(h.counts), h.fixable, h.uncovered
	for _, n := range h.counts {
		out.CVEs += n
	}
	byCVE := map[*cveInfo]*endpointVuln{}
	for _, t := range rep.targets {
		if !t.hosts.has(h.slot) {
			continue
		}
		for _, f := range t.findings {
			v := byCVE[f.cve]
			if v == nil {
				v = &endpointVuln{ID: f.cve.id}
				byCVE[f.cve] = v
			}
			v.severity, v.fixable = max(v.severity, f.severity), v.fixable || f.canFix()
			i := slices.IndexFunc(v.Affected, func(a *endpointAffected) bool { return a.Version == t.version && a.Fixed == f.fixed && a.Pro == f.pro })
			if i < 0 {
				i = len(v.Affected)
				v.Affected = append(v.Affected, &endpointAffected{Version: t.version, Fixed: f.fixed, Pro: f.pro})
			}
			a := v.Affected[i]
			a.names = append(append(a.names, t.pkg), t.names...)
			a.Packages = append(a.Packages, t.names...)
		}
	}
	for _, v := range byCVE {
		var names []string
		for _, a := range v.Affected {
			names = append(names, a.names...)
		}
		if q.match(v.severity, v.fixable, v.ID, names...) {
			v.Severity = sevNames[v.severity]
			out.Items = append(out.Items, v)
		}
	}
	slices.SortFunc(out.Items, func(a, b *endpointVuln) int {
		return cmp.Or(cmp.Compare(b.severity, a.severity), compareCVE(b.ID, a.ID))
	})
	out.Total = len(out.Items)
	out.Items = page(out.Items, offset, limit)
	for _, v := range out.Items {
		for _, a := range v.Affected {
			a.Packages = addNames(nil, a.Packages)
		}
		slices.SortFunc(v.Affected, func(a, b *endpointAffected) int {
			return cmp.Or(cmp.Compare(a.Packages[0], b.Packages[0]), cmp.Compare(a.Version, b.Version))
		})
	}
	writeJSON(w, out)
}

// --- settings ---------------------------------------------------------------

type advisorySourceView struct {
	Label       string   `json:"label"`
	Size        string   `json:"size"` // of the first download
	Endpoints   int      `json:"endpoints"`
	Releases    []string `json:"releases"`
	DataDate    int64    `json:"data_date"`
	RefreshedAt int64    `json:"refreshed_at"`
	CheckedAt   int64    `json:"checked_at"`
	Error       string   `json:"error"`
	Downloaded  int64    `json:"downloaded"` // by the last refresh that found changes
}

func (s *Server) getAdvisories(w http.ResponseWriter, r *http.Request) {
	db := s.adv.handle()
	states := map[string]*sourceState{}
	if db != nil {
		var err error
		if states, err = sourceStates(db); err != nil {
			serverError(w, err)
			return
		}
	}
	endpoints := map[string]int{}
	x := &s.st.sw
	x.mu.RLock()
	for _, h := range x.hosts {
		if src, _, _ := sourceFor(h); src != nil {
			endpoints[src.key]++
		}
	}
	x.mu.RUnlock()
	views := []advisorySourceView{}
	for _, src := range advisorySources {
		v := advisorySourceView{Label: src.label, Size: src.size, Endpoints: endpoints[src.key], Releases: []string{}}
		if st := states[src.key]; st != nil {
			v.DataDate, v.RefreshedAt, v.CheckedAt, v.Error, v.Downloaded = st.dataDate, st.refreshedAt, st.checkedAt, st.err, st.downloaded
			v.Releases = append(v.Releases, st.releases...)
		}
		views = append(views, v)
	}
	out := map[string]any{"enabled": db != nil, "url": s.adv.url, "sources": views}
	if db != nil {
		var size int64
		for _, suffix := range []string{"", "-wal"} {
			if fi, err := os.Stat(s.adv.path + suffix); err == nil {
				size += fi.Size()
			}
		}
		out["stored"] = size
	}
	s.adv.mu.RLock()
	if p := s.adv.progress; p != nil {
		out["progress"] = map[string]any{"label": p.source.label, "done": p.zip.bytes.Load(), "total": p.expect.Load(), "started_at": p.started}
	}
	s.adv.mu.RUnlock()
	writeJSON(w, out)
}

func (s *Server) putAdvisories(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Enabled == nil {
		httpError(w, http.StatusBadRequest, "enabled is required")
		return
	}
	val := ""
	if *in.Enabled {
		val = "on"
	}
	if err := s.st.SetSetting(advisoriesSetting, val); err != nil {
		serverError(w, err)
		return
	}
	var err error
	if *in.Enabled {
		err = s.adv.open()
		s.adv.poke(false)
	} else {
		err = s.adv.remove()
	}
	if err == nil {
		err = s.vulns.update()
	}
	if err != nil {
		serverError(w, err)
		return
	}
	s.getAdvisories(w, r)
}

func (s *Server) refreshAdvisories(w http.ResponseWriter, r *http.Request) {
	if s.adv.handle() == nil {
		httpError(w, http.StatusConflict, "CVE matching is turned off")
		return
	}
	s.adv.poke(true)
	s.getAdvisories(w, r)
}
