package server

import (
	"cmp"
	"context"
	"database/sql"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ranium/internal/proto"
)

// CVE matching.
//
// Endpoints with the same release and package version have the same
// vulnerabilities, so each such combination, a target, is evaluated once and
// remembered until the advisories change. A fleet-wide report is then put
// together in memory. Storing the results would take a row for every CVE and
// target, thousands for each kernel, only to recompute them after every
// refresh.

// targetKey is what advisories are matched against.
type targetKey struct {
	source  *advisorySource
	release string
	pkg     string // as the source names it
	version string
	module  string
	likely  string // kind of a package from another distribution, see likely.go
}

type finding struct {
	cve      *cveInfo
	record   int64
	severity uint8
	fixed    string // empty: no fix yet
	pro      bool   // the fix needs Ubuntu Pro
}

// canFix tells whether updating the package gets rid of it.
func (f finding) canFix() bool { return f.fixed != "" && !f.pro }

// cveInfo is shared by all findings of a CVE.
type cveInfo struct{ id string }

// advisoryRow is a row of the affected table with its record.
type advisoryRow struct {
	versionRange
	record   int64
	severity uint8
	pro      bool
	module   string
	cves     []*cveInfo
}

// evaluate returns the CVEs that affect a version, given all the rows of its
// package, ordered by record.
func evaluate(k targetKey, rows []advisoryRow) []finding {
	byCVE := map[*cveInfo]int{}
	var out []finding
	for len(rows) > 0 {
		n := 1
		for n < len(rows) && rows[n].record == rows[0].record {
			n++
		}
		row, fixed, pro, ok := evaluateRecord(k, rows[:n])
		rows = rows[n:]
		if !ok {
			continue
		}
		for _, c := range row.cves {
			f := finding{cve: c, record: row.record, severity: row.severity, fixed: fixed, pro: pro}
			i, seen := byCVE[c]
			if !seen {
				byCVE[c] = len(out)
				out = append(out, f)
				continue
			}
			// Several advisories for one CVE: it takes the newest version to
			// have them all.
			f.severity = max(f.severity, out[i].severity)
			if out[i].fixed != "" && k.source.compare(out[i].fixed, f.fixed) > 0 {
				f.fixed, f.pro, f.record = out[i].fixed, out[i].pro, out[i].record
			}
			out[i] = f
		}
	}
	return out
}

// evaluateRecord decides whether one advisory applies.
//
// Ubuntu may list a package twice, for everyone and for Ubuntu Pro. The first
// says "no fix" where only the second has one, so a version that either of
// them calls fixed is fixed.
func evaluateRecord(k targetKey, rows []advisoryRow) (hit advisoryRow, fixed string, pro, ok bool) {
	var affected, patched [2]bool
	for _, r := range rows {
		if (r.module == "") != (k.module == "") || r.module != "" && !slices.Contains(strings.Fields(r.module), k.module) {
			continue
		}
		list := 0
		if r.pro {
			list = 1
		}
		if r.introduced != "" && k.compare(r.introduced) < 0 {
			continue
		}
		if r.fixed != "" && k.hasFix(r.fixed) {
			patched[list] = true
			continue
		}
		if r.last != "" && k.compare(r.last) > 0 {
			continue
		}
		affected[list] = true
		// Prefer a fix that everyone can install.
		if !ok || fixed == "" || pro && !r.pro && r.fixed != "" {
			hit, fixed, pro = r, r.fixed, r.pro && r.fixed != ""
		}
		ok = true
	}
	for i := range patched {
		if patched[i] && !affected[i] {
			ok = false
		}
	}
	return hit, fixed, pro, ok
}

// --- mapping endpoints and packages to advisories ----------------------------

// sourceFor finds the advisories for an endpoint, or says why there are none.
func sourceFor(h *softwareHost) (src *advisorySource, release, reason string) {
	switch h.Platform {
	case "":
		return nil, "", "The endpoint didn't report its operating system."
	case "redhat":
		return nil, "", "Red Hat publishes advisories per product stream, which can't be told from the installed packages."
	}
	if h.Kind == proto.SoftwareWindows {
		return nil, "", "There are no advisories that identify Windows programs reliably. Windows Update still reports missing security updates."
	}
	src = sourceByKey(h.Platform)
	if src == nil || src.kind != h.Kind {
		return nil, "", "OSV.dev has no advisories for this distribution."
	}
	m := src.release.FindStringSubmatch(h.PlatformVersion)
	if m == nil {
		return nil, "", "This is a testing or rolling release, which advisories don't cover."
	}
	return src, m[1], ""
}

var (
	debianSignedKernel = regexp.MustCompile(`^linux-signed(-[\d.]+)?-[a-z0-9]+$`)
	kernelSource       = regexp.MustCompile(`^linux(-|$)`)
	kernelPackage      = regexp.MustCompile(`^linux-(image|modules)`)
)

// targetsFor returns what to match for an installed package. covered is false
// if the distribution's advisories say nothing about it.
func targetsFor(src *advisorySource, release string, it *softwareItem) (keys []targetKey, covered bool) {
	k := targetKey{source: src, release: release, pkg: cmp.Or(it.Source, it.Name), version: cmp.Or(it.SourceVersion, it.Version), module: it.Module}
	switch src.kind {
	case proto.SoftwareRPM:
		// The same name in another repository, such as EPEL or a vendor's own,
		// has unrelated versions.
		if !strings.HasPrefix(strings.ToLower(it.Publisher), src.vendor) {
			return nil, false
		}
		if it.Module == "" && strings.Contains(it.Version, ".module") {
			return nil, false // rpm was too old to tell the stream
		}
		bin := k
		bin.pkg, bin.version = it.Name, it.Version
		if src.key == "almalinux" || bin == k {
			return []targetKey{bin}, true
		}
		return []targetKey{k, bin}, true
	case proto.SoftwareDeb:
		if src.key == "ubuntu" && strings.Contains(strings.ToLower(k.pkg+k.version), "fips") {
			return nil, false
		}
		// Signed kernels are built from a source package of their own, but
		// advisories only name the original. The image has its version.
		if src.key == "debian" {
			if m := debianSignedKernel.FindStringSubmatch(k.pkg); m != nil {
				k.pkg, k.version = "linux"+m[1], it.Version
			}
		} else if rest, ok := strings.CutPrefix(k.pkg, "linux-signed"); ok {
			k.pkg, k.version = "linux"+rest, it.Version
		}
		// Kernel headers, libc headers and documentation come from the kernel
		// source too, but don't run it.
		if kernelSource.MatchString(k.pkg) && strings.HasPrefix(it.Name, "linux-") && !kernelPackage.MatchString(it.Name) {
			return nil, true
		}
	}
	return []targetKey{k}, true
}

// --- the report -------------------------------------------------------------

const (
	coverNoSoftware = "no_software" // nothing reported yet
	coverNone       = "not_covered"
	coverPending    = "pending" // advisories not downloaded yet
	coverEnded      = "ended"   // the release gets no new advisories
	coverFull       = "covered"
)

type coverage struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type reportTarget struct {
	targetKey
	findings []finding
	hosts    bitset
	names    []string // installed packages
	group    string   // their source package
	kernel   bool     // a likely match of the kernel, or of what is built with it
}

// canFix tells whether updating the package is known to get rid of a finding.
func (t *reportTarget) canFix(f finding) bool { return t.likely == "" && f.canFix() }

type reportCVE struct {
	*cveInfo
	kernel    bool // nothing but a likely match of the kernel
	severity  uint8
	record    int64    // one that describes it
	endpoints int      // known to be affected
	likely    int      // others that likely are
	packages  []string // as the advisories name them
	sources   []string // the source packages installed
	fixable   bool     // on some endpoint, by updating
}

type reportHost struct {
	coverage
	label     string // distribution and release
	slot      int
	counts    [sevCount]int // likely CVEs, also of the kernel, if there are no advisories for it
	fixable   int
	uncovered int // packages from elsewhere
}

type vulnReport struct {
	gen, version uint64
	noLikely     bool
	kernelHosts  int // endpoints with likely CVEs of the kernel
	builtAt      int64
	cves         []*reportCVE    // worst first
	targets      []*reportTarget // likely ones last
	hosts        map[string]*reportHost
	slots        []string // endpoint ids
}

type vulnMatcher struct {
	st  *Store
	adv *advisories

	noLikely atomic.Bool // turned off in the settings

	buildMu   sync.Mutex // guards what follows
	version   uint64
	cves      map[string]*cveInfo
	cache     map[targetKey][]finding
	published map[pkgKey]buildSet

	mu     sync.RWMutex
	report *vulnReport // nil: turned off or not built yet
}

func newVulnMatcher(st *Store, adv *advisories) *vulnMatcher { return &vulnMatcher{st: st, adv: adv} }

func (m *vulnMatcher) current() *vulnReport {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.report
}

func (m *vulnMatcher) run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		if err := m.update(); err != nil {
			log.Printf("CVE matching: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// wanted returns the releases endpoints run, by source.
func (m *vulnMatcher) wanted() map[string][]string {
	out := map[string][]string{}
	x := &m.st.sw
	x.mu.RLock()
	defer x.mu.RUnlock()
	for _, h := range x.hosts {
		if src, release, _ := sourceFor(h); src != nil && !slices.Contains(out[src.key], release) {
			out[src.key] = append(out[src.key], release)
		}
	}
	return out
}

// update rebuilds the report if the inventory or the advisories have changed.
func (m *vulnMatcher) update() error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	db, version := m.adv.handle(), m.adv.version.Load()
	m.st.sw.mu.RLock()
	gen := m.st.sw.gen
	m.st.sw.mu.RUnlock()
	noLikely := m.noLikely.Load()
	old := m.current()
	if db == nil {
		if old != nil {
			m.cache, m.cves, m.published = nil, nil, nil
			m.publish(nil)
		}
		return nil
	}
	if old != nil && old.gen == gen && old.version == version && old.noLikely == noLikely {
		return nil
	}
	if m.cache == nil || m.version != version {
		m.cache, m.cves, m.published, m.version = map[targetKey][]finding{}, map[string]*cveInfo{}, map[pkgKey]buildSet{}, version
	}
	data, err := loadAdvisoryIndex(db)
	if err != nil {
		return err
	}
	r := &vulnReport{version: version, noLikely: noLikely, builtAt: now(), hosts: map[string]*reportHost{}}
	targets, uncovered := m.collect(r, data)
	if !noLikely {
		likely, err := m.findLikely(db, data, targets, uncovered)
		if err != nil {
			return err
		}
		targets = append(targets, likely...)
	}
	if err := m.evaluateAll(db, data, targets); err != nil {
		return err
	}
	r.targets = targets
	r.summarize()
	m.publish(r)
	return nil
}

func (m *vulnMatcher) publish(r *vulnReport) {
	m.mu.Lock()
	m.report = r
	m.mu.Unlock()
}

// advisoryIndex is the small part of the advisory database kept at hand.
type advisoryIndex struct {
	releases map[string]map[string]int64 // source, name
	packages map[string]int64
	stored   map[string][]string // releases imported, by source
	errs     map[string]string
	active   map[string]map[string]bool
}

func loadAdvisoryIndex(db *sql.DB) (*advisoryIndex, error) {
	ix := &advisoryIndex{releases: map[string]map[string]int64{}, stored: map[string][]string{}, errs: map[string]string{}, active: map[string]map[string]bool{}}
	var err error
	if ix.packages, err = loadIDs(db, `SELECT name, id FROM packages`); err != nil {
		return nil, err
	}
	states, err := sourceStates(db)
	if err != nil {
		return nil, err
	}
	for key, st := range states {
		ix.stored[key], ix.errs[key] = st.releases, st.err
		if ix.releases[key], err = loadIDs(db, `SELECT name, id FROM releases WHERE source=?`, key); err != nil {
			return nil, err
		}
		if ix.active[key], err = activeReleases(db, key, st.dataDate, ix.releases[key]); err != nil {
			return nil, err
		}
	}
	return ix, nil
}

// activeReleases tells releases that still get advisories from those that
// have reached their end of life. Nothing in the data says so, but the latter
// are left out of new advisories: they have less than a twentieth of what the
// busiest release got in the last 90 days.
func activeReleases(db *sql.DB, source string, date int64, releases map[string]int64) (map[string]bool, error) {
	rows, err := db.Query(`SELECT releases, count(*) FROM records WHERE source=? AND published>? GROUP BY releases`, source, date-90*86400)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bits := releaseBits(releases)
	counts, most := map[string]int{}, 0
	for rows.Next() {
		var mask int64
		var n int
		if err := rows.Scan(&mask, &n); err != nil {
			return nil, err
		}
		for name, id := range releases {
			if mask&bits[id] != 0 {
				counts[name] += n
				most = max(most, counts[name])
			}
		}
	}
	active := map[string]bool{}
	for name, n := range counts {
		active[name] = n*20 >= most
	}
	return active, rows.Err()
}

func (ix *advisoryIndex) coverage(src *advisorySource, release string) coverage {
	switch {
	case !slices.Contains(ix.stored[src.key], release):
		c := coverage{coverPending, "Advisories for " + src.label + " " + release + " haven't been downloaded yet."}
		if err := ix.errs[src.key]; err != "" {
			c.Reason += " The last attempt failed: " + err
		}
		return c
	case ix.releases[src.key][release] == 0:
		return coverage{coverNone, "OSV.dev has no advisories for " + src.label + " " + release + "."}
	case !ix.active[src.key][release]:
		return coverage{coverEnded, src.label + " " + release + " no longer gets new advisories. Only older CVEs are listed."}
	}
	c := coverage{Status: coverFull}
	if src.fixedOnly {
		c.Reason = src.label + " only publishes CVEs that it has fixed. Others can't be listed."
	}
	return c
}

// collect works out the coverage of every endpoint and which targets there
// are. It also returns the packages of endpoints without advisories.
func (m *vulnMatcher) collect(r *vulnReport, ix *advisoryIndex) ([]*reportTarget, []uncoveredItem) {
	type group struct {
		src     *advisorySource
		release string
		hosts   bitset
	}
	type groupKey struct {
		src     *advisorySource
		release string
	}
	x := &m.st.sw
	x.mu.RLock()
	defer x.mu.RUnlock()
	r.gen = x.gen
	r.slots = make([]string, len(x.slots))
	groups := map[groupKey]*group{}
	bySlot := make([]*reportHost, len(x.slots))
	var without bitset
	for id, h := range x.hosts {
		src, release, reason := sourceFor(h)
		rh := &reportHost{coverage: coverage{coverNone, reason}, slot: h.slot, label: strings.TrimSpace(h.Platform + " " + h.PlatformVersion)}
		if src != nil {
			rh.coverage, rh.label = ix.coverage(src, release), src.label+" "+release
			if rh.Status == coverFull || rh.Status == coverEnded {
				g := groups[groupKey{src, release}]
				if g == nil {
					g = &group{src: src, release: release}
					groups[groupKey{src, release}] = g
				}
				g.hosts.set(h.slot)
			}
		}
		if rh.Status == coverNone && h.Kind != proto.SoftwareWindows {
			without.set(h.slot)
		}
		r.hosts[id], r.slots[h.slot], bySlot[h.slot] = rh, id, rh
	}
	targets := map[targetKey]*reportTarget{}
	var uncovered []uncoveredItem
	for _, it := range x.items {
		if hosts := it.hosts.and(without); hosts != nil {
			uncovered = append(uncovered, uncoveredItem{it, hosts})
		}
		for _, g := range groups {
			if g.src.kind != it.kind {
				continue
			}
			hosts := it.hosts.and(g.hosts)
			if hosts == nil {
				continue
			}
			keys, covered := targetsFor(g.src, g.release, it)
			if !covered {
				hosts.each(func(i int) { bySlot[i].uncovered++ })
			}
			for _, k := range keys {
				if ix.packages[k.pkg] == 0 {
					continue // no advisory mentions it
				}
				t := targets[k]
				if t == nil {
					t = &reportTarget{targetKey: k, group: cmp.Or(it.Source, it.Name)}
					targets[k] = t
				}
				t.hosts.or(hosts)
				if !slices.Contains(t.names, it.Name) {
					t.names = append(t.names, it.Name)
				}
			}
		}
	}
	return sortedTargets(targets), uncovered
}

func sortedTargets(targets map[targetKey]*reportTarget) []*reportTarget {
	out := make([]*reportTarget, 0, len(targets))
	for _, t := range targets {
		slices.Sort(t.names)
		out = append(out, t)
	}
	return out
}

// and returns the intersection, or nil if it is empty.
func (b bitset) and(o bitset) bitset {
	out := make(bitset, min(len(b), len(o)))
	var any uint64
	for i := range out {
		out[i] = b[i] & o[i]
		any |= out[i]
	}
	if any == 0 {
		return nil
	}
	return out
}

// evaluateAll fills in the findings, from the cache where possible.
func (m *vulnMatcher) evaluateAll(db *sql.DB, ix *advisoryIndex, targets []*reportTarget) error {
	todo := map[pkgKey][]*reportTarget{}
	cache := make(map[targetKey][]finding, len(targets)) // drops what is gone
	for _, t := range targets {
		if f, ok := m.cache[t.targetKey]; ok {
			t.findings, cache[t.targetKey] = f, f
			continue
		}
		k := ix.key(t.targetKey)
		todo[k] = append(todo[k], t)
	}
	q, err := db.Prepare(`SELECT a.record, a.introduced, a.fixed, a.last, max(a.severity, iif(a.severity=0, r.severity, 0)), a.pro, a.module, r.cves
	   FROM affected a JOIN records r ON r.id=a.record WHERE a.release=? AND a.package=? ORDER BY a.record, a.n`)
	if err != nil {
		return err
	}
	defer q.Close()
	for k, ts := range todo {
		rows, err := m.loadRows(q, k.release, k.pkg)
		if err != nil {
			return err
		}
		for _, t := range ts {
			t.findings = evaluate(t.targetKey, rows)
			cache[t.targetKey] = t.findings
		}
	}
	m.cache = cache
	return nil
}

func (m *vulnMatcher) loadRows(q *sql.Stmt, release, pkg int64) ([]advisoryRow, error) {
	rows, err := q.Query(release, pkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []advisoryRow
	for rows.Next() {
		var r advisoryRow
		var cves string
		if err := rows.Scan(&r.record, &r.introduced, &r.fixed, &r.last, &r.severity, &r.pro, &r.module, &cves); err != nil {
			return nil, err
		}
		for _, id := range strings.Fields(cves) {
			c := m.cves[id]
			if c == nil {
				c = &cveInfo{id: strings.Clone(id)}
				m.cves[c.id] = c
			}
			r.cves = append(r.cves, c)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// summarize derives the fleet's CVE list and each endpoint's numbers. The
// same CVE can be rated differently by two distributions, or for two
// packages; it counts once, at its worst. Confirmed ratings come before those
// of likely matches.
func (r *vulnReport) summarize() {
	type rated struct {
		*reportCVE
		hosts  [sevCount]bitset
		likely bitset
		fix    bitset
		sure   bool // confirmed somewhere
	}
	byCVE := map[*cveInfo]*rated{}
	var kernelHosts bitset
	for _, t := range r.targets {
		if t.kernel && len(t.findings) > 0 {
			kernelHosts.or(t.hosts)
		}
		for _, f := range t.findings {
			c := byCVE[f.cve]
			if c == nil {
				c = &rated{reportCVE: &reportCVE{cveInfo: f.cve, kernel: true}}
				byCVE[f.cve] = c
			}
			c.kernel = c.kernel && t.kernel
			if t.likely == "" {
				c.sure = true
			} else {
				c.likely.or(t.hosts)
			}
			if c.record == 0 || f.severity > c.severity && (t.likely == "" || !c.sure) {
				c.severity, c.record = f.severity, f.record
			}
			c.hosts[f.severity].or(t.hosts)
			if t.canFix(f) {
				c.fix.or(t.hosts)
			}
			if !slices.Contains(c.packages, t.pkg) {
				c.packages = append(c.packages, t.pkg)
			}
			if !slices.Contains(c.sources, t.group) {
				c.sources = append(c.sources, t.group)
			}
		}
	}
	r.kernelHosts = kernelHosts.count()
	bySlot := make([]*reportHost, len(r.slots))
	for _, h := range r.hosts {
		bySlot[h.slot] = h
	}
	r.cves = make([]*reportCVE, 0, len(byCVE))
	for _, c := range byCVE {
		var seen bitset
		for sev := sevCount - 1; sev >= 0; sev-- {
			c.hosts[sev].each(func(i int) {
				if !seen.has(i) {
					seen.set(i)
					bySlot[i].counts[sev]++
				}
			})
		}
		c.fix.each(func(i int) { bySlot[i].fixable++ })
		c.reportCVE.likely = c.likely.count()
		c.endpoints, c.fixable = seen.count()-c.reportCVE.likely, c.fix.count() > 0
		slices.Sort(c.packages)
		r.cves = append(r.cves, c.reportCVE)
	}
	slices.SortFunc(r.cves, func(a, b *reportCVE) int {
		return cmp.Or(cmp.Compare(b.severity, a.severity), cmp.Compare(b.endpoints, a.endpoints), cmp.Compare(b.likely, a.likely), compareCVE(b.id, a.id))
	})
}

// compareCVE orders ids by year and number.
func compareCVE(a, b string) int {
	return cmp.Or(cmp.Compare(a[:min(len(a), 9)], b[:min(len(b), 9)]), cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
}
