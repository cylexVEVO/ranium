package server

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ranium/internal/proto"
	"ranium/internal/vercmp"
)

// Security advisories.
//
// OSV.dev republishes the distributions' own advisories in one format, as a
// zip archive per distribution. The server downloads those and compares them
// with the software inventory itself (vulns.go), so what is installed is never
// sent anywhere. Nothing is downloaded until this is turned on.
//
// Only distributions and releases that endpoints run are imported. The data
// lives in its own database file: an import writes for a while, which must not
// hold up the main database, and it can be deleted and downloaded again.

// DefaultAdvisoryURL is OSV.dev's public export.
// https://google.github.io/osv.dev/data/#data-dumps
const DefaultAdvisoryURL = "https://osv-vulnerabilities.storage.googleapis.com"

const (
	advisoriesFile    = "advisories.db"
	advisoriesSetting = "advisories"  // "on" if turned on
	likelySetting     = "likely_cves" // "off" if turned off

	advisoryEvery = 24 * time.Hour
	advisoryRetry = time.Hour
)

const advisorySchema = `
CREATE TABLE IF NOT EXISTS sources (
  key TEXT PRIMARY KEY,
  etag TEXT NOT NULL DEFAULT '',
  data_date INTEGER NOT NULL DEFAULT 0,
  refreshed_at INTEGER NOT NULL DEFAULT 0, -- last time this was known to be current
  checked_at INTEGER NOT NULL DEFAULT 0,   -- last attempt, with its error
  error TEXT NOT NULL DEFAULT '',
  downloaded INTEGER NOT NULL DEFAULT 0,
  releases TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS releases (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL, name TEXT NOT NULL,
  UNIQUE(source, name)
);
CREATE TABLE IF NOT EXISTS packages (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL, name TEXT NOT NULL,
  crc INTEGER NOT NULL, size INTEGER NOT NULL,
  published INTEGER NOT NULL,
  releases INTEGER NOT NULL,
  cves TEXT NOT NULL, severity INTEGER NOT NULL, score REAL NOT NULL, summary TEXT NOT NULL,
  UNIQUE(source, name)
);
CREATE TABLE IF NOT EXISTS affected (
  release INTEGER NOT NULL, package INTEGER NOT NULL, record INTEGER NOT NULL, n INTEGER NOT NULL,
  introduced TEXT NOT NULL, fixed TEXT NOT NULL, last TEXT NOT NULL,
  severity INTEGER NOT NULL, pro INTEGER NOT NULL, module TEXT NOT NULL,
  PRIMARY KEY(release, package, record, n)
) WITHOUT ROWID;
PRAGMA user_version = 1;
`

// Severities, lowest first.
const (
	sevUnknown = iota
	sevNegligible
	sevLow
	sevMedium
	sevHigh
	sevCritical
	sevCount
)

var sevNames = [sevCount]string{"unknown", "negligible", "low", "medium", "high", "critical"}

func parseSeverity(s string) uint8 {
	switch strings.ToLower(s) {
	case "critical":
		return sevCritical
	case "high", "important":
		return sevHigh
	case "medium", "moderate":
		return sevMedium
	case "low":
		return sevLow
	case "negligible", "unimportant":
		return sevNegligible
	}
	return sevUnknown
}

// advisorySource is a distribution with usable advisories.
type advisorySource struct {
	key       string // also the platform name agents report
	label     string
	kind      string
	ecosystem string // the name OSV uses, also of the directory
	prefix    string // of the records to use
	compare   func(a, b string) int
	release   *regexp.Regexp // finds the release in the platform version
	vendor    string         // rpm vendor of the distribution's own packages
	size      string         // of the first download
	link      func(record, cve, release string) string
	fixedOnly bool // vulnerabilities without a fix aren't published
}

// The records used, and how they name packages, as found in the archives in
// December 2026. The smallest come first, so that they don't wait for Ubuntu.
// The schema's description says "source package" throughout, which isn't what
// the RHEL rebuilds do.
var advisorySources = []*advisorySource{
	{
		key: "alpine", label: "Alpine", kind: proto.SoftwareAPK, ecosystem: "Alpine", compare: vercmp.APK, size: "about 10 MB",
		prefix: "ALPINE-CVE-", release: regexp.MustCompile(`^(\d+\.\d+)(?:\.\d+)?$`), fixedOnly: true,
		link: func(_, cve, _ string) string { return "https://security.alpinelinux.org/vuln/" + cve },
	},
	{
		key: "almalinux", label: "AlmaLinux", kind: proto.SoftwareRPM, ecosystem: "AlmaLinux", compare: vercmp.RPM, size: "about 10 MB",
		// By binary package.
		prefix: "ALSA-", release: regexp.MustCompile(`^(\d+)(?:\.\d+)*$`), vendor: "almalinux", fixedOnly: true,
		link: func(record, _, release string) string {
			return "https://errata.almalinux.org/" + release + "/" + strings.ReplaceAll(record, ":", "-") + ".html"
		},
	},
	{
		key: "rocky", label: "Rocky Linux", kind: proto.SoftwareRPM, ecosystem: "Rocky Linux", compare: vercmp.RPM, size: "about 10 MB",
		// By source package, and in newer records by binary package.
		prefix: "RLSA-", release: regexp.MustCompile(`^(\d+)(?:\.\d+)*$`), vendor: "rocky", fixedOnly: true,
		link: func(record, _, _ string) string { return "https://errata.rockylinux.org/" + url.PathEscape(record) },
	},
	{
		key: "debian", label: "Debian", kind: proto.SoftwareDeb, ecosystem: "Debian", compare: vercmp.Deb, size: "about 100 MB",
		// One record per CVE, by source package, including CVEs without a fix.
		// The DSA and DLA records bundle the same fixes.
		prefix: "DEBIAN-CVE-", release: regexp.MustCompile(`^(\d+)(?:\.\d+)*$`),
		link: func(_, cve, _ string) string { return "https://security-tracker.debian.org/tracker/" + cve },
	},
	{
		key: "ubuntu", label: "Ubuntu", kind: proto.SoftwareDeb, ecosystem: "Ubuntu", compare: vercmp.Deb, size: "about 1 GB",
		// Likewise. The USN records bundle the same fixes.
		prefix: "UBUNTU-CVE-", release: regexp.MustCompile(`^(\d\d\.\d\d)(?:\.\d+)?$`),
		link: func(_, cve, _ string) string { return "https://ubuntu.com/security/" + cve },
	},
}

func sourceByKey(key string) *advisorySource {
	for _, s := range advisorySources {
		if s.key == key {
			return s
		}
	}
	return nil
}

// ecosystemRelease reads "Ubuntu:24.04:LTS", "Alpine:v3.20" and so on. pro
// marks packages and fixes that need an Ubuntu Pro subscription. Its FIPS
// variants have their own version numbers and are left out.
func (s *advisorySource) ecosystemRelease(eco string) (release string, pro, ok bool) {
	rest, ok := strings.CutPrefix(eco, s.ecosystem+":")
	if !ok {
		return "", false, false
	}
	if s.key == "ubuntu" {
		rest, pro = strings.CutPrefix(rest, "Pro:")
		rest = strings.TrimSuffix(rest, ":LTS")
	}
	if s.key == "alpine" {
		rest = strings.TrimPrefix(rest, "v")
	}
	m := s.release.FindStringSubmatch(rest)
	if m == nil || m[1] != rest {
		return "", false, false
	}
	return rest, pro, true
}

// --- records ----------------------------------------------------------------

// osvRecord is the part of an OSV record that is used.
// https://ossf.github.io/osv-schema/
type osvRecord struct {
	ID        string        `json:"id"`
	Published time.Time     `json:"published"`
	Withdrawn string        `json:"withdrawn"`
	Upstream  []string      `json:"upstream"`
	Related   []string      `json:"related"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Severity  []osvSeverity `json:"severity"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
		Specific struct {
			Urgency  string `json:"urgency"`         // Debian
			Priority string `json:"ubuntu_priority"` // where it differs from the CVE's
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// versionRange is affected from introduced ("" is every version) up to, but
// not including, fixed or up to and including last. Without either, there is
// no fix.
type versionRange struct{ introduced, fixed, last string }

type affectedRow struct {
	release, pkg string
	versionRange
	severity uint8 // sevUnknown: that of the record
	pro      bool
	module   string // rpm module streams this applies to, separated by spaces
}

type advisory struct {
	file      zipFile
	published int64
	releases  []string // all it mentions, also those not imported
	cves      []string
	severity  uint8
	score     float64
	summary   string
	rows      []affectedRow
}

var (
	cveRe        = regexp.MustCompile(`^CVE-\d{4}-\d{4,12}$`)
	streamRe     = regexp.MustCompile(`[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+`)
	unknownRange = errors.New("no usable version range")
)

const (
	maxAdvisoryRows = 200_000 // of one record
	maxSourceRows   = 20_000_000
	maxSummary      = 300
)

// parse converts a record, keeping what concerns the wanted releases. It
// returns nil if there is nothing to keep but the file itself.
func (s *advisorySource) parse(f zipFile, data []byte, wanted map[string]bool) (*advisory, error) {
	var rec osvRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	a := &advisory{file: f, published: rec.Published.Unix()}
	if rec.Withdrawn != "" {
		return a, nil
	}
	for _, id := range append(rec.Upstream, rec.Related...) {
		if cveRe.MatchString(id) && !slices.Contains(a.cves, id) {
			a.cves = append(a.cves, id)
		}
	}
	if i := strings.Index(rec.ID, "CVE-"); len(a.cves) == 0 && i >= 0 && cveRe.MatchString(rec.ID[i:]) {
		a.cves = []string{rec.ID[i:]}
	}
	if len(a.cves) == 0 {
		return a, nil // a bug fix
	}

	title := rec.Summary
	if s.kind == proto.SoftwareRPM { // "Important: nodejs:18 security update"
		if sev, rest, ok := strings.Cut(rec.Summary, ": "); ok {
			a.severity, title = parseSeverity(sev), rest
		}
	} else {
		a.severity, a.score = recordSeverity(rec.Severity)
	}
	a.summary = proto.CleanField(cmp.Or(rec.Summary, firstSentence(rec.Details)))
	streams := strings.Join(streamRe.FindAllString(title, 8), " ")

	for _, aff := range rec.Affected {
		release, pro, ok := s.ecosystemRelease(aff.Package.Ecosystem)
		if !ok {
			continue
		}
		if !slices.Contains(a.releases, release) {
			a.releases = append(a.releases, release)
		}
		name := aff.Package.Name
		if !wanted[release] || name == "" || len(name) > proto.MaxSoftwareField {
			continue
		}
		row := affectedRow{release: release, pkg: name, pro: pro, severity: parseSeverity(cmp.Or(aff.Specific.Priority, aff.Specific.Urgency))}
		for _, r := range aff.Ranges {
			if r.Type != "ECOSYSTEM" {
				continue
			}
			ranges, err := s.ranges(r.Events)
			if err != nil {
				return nil, err
			}
			for _, row.versionRange = range ranges {
				row.module = ""
				if strings.Contains(row.fixed, ".module") {
					// Versions of different streams can't be compared, so note
					// which one this is. "?" matches none.
					row.module = cmp.Or(streams, "?")
				}
				a.rows = append(a.rows, row)
			}
		}
		if len(a.rows) > maxAdvisoryRows {
			return nil, errors.New("too many affected packages")
		}
	}
	return a, nil
}

// ranges turns OSV events into version ranges, following the evaluation
// algorithm in the schema.
func (s *advisorySource) ranges(events []osvEvent) ([]versionRange, error) {
	type event struct {
		version string
		kind    int // on equal versions, a fix comes last
	}
	const intro, last, fixed = 0, 1, 2
	var evs []event
	for _, e := range events {
		switch {
		case e.Introduced != "":
			evs = append(evs, event{e.Introduced, intro})
		case e.Fixed != "":
			evs = append(evs, event{e.Fixed, fixed})
		case e.LastAffected != "":
			evs = append(evs, event{e.LastAffected, last})
		}
	}
	for _, e := range evs {
		if len(e.version) > proto.MaxSoftwareField {
			return nil, unknownRange
		}
	}
	slices.SortStableFunc(evs, func(a, b event) int {
		// "0" is before every version, whatever the ordering makes of it.
		if az, bz := a.version == "0", b.version == "0"; az != bz {
			if az {
				return -1
			}
			return 1
		}
		return cmp.Or(s.compare(a.version, b.version), cmp.Compare(a.kind, b.kind))
	})
	var out []versionRange
	var cur *versionRange
	for _, e := range evs {
		switch {
		case e.kind == intro && cur == nil:
			cur = &versionRange{introduced: e.version}
			if e.version == "0" {
				cur.introduced = ""
			}
		case e.kind != intro && cur != nil:
			if e.kind == fixed {
				cur.fixed = e.version
			} else {
				cur.last = e.version
			}
			// Alpine uses "fixed in 0" for packages that were never affected.
			if e.version != "0" {
				out = append(out, *cur)
			}
			cur = nil
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out, nil
}

func firstSentence(s string) string {
	s = strings.Join(strings.Fields(s[:min(len(s), 4*maxSummary)]), " ")
	if i := strings.Index(s, ". "); i > 0 && i < maxSummary {
		return s[:i+1]
	}
	return s
}

// recordSeverity prefers the distribution's own rating over a CVSS score.
func recordSeverity(list []osvSeverity) (uint8, float64) {
	var sev uint8
	var score float64
	for _, v := range list {
		if v.Type == "CVSS_V3" {
			score = max(score, cvss3(v.Score))
		} else if p := parseSeverity(v.Score); p != sevUnknown {
			sev = p
		}
	}
	if sev == sevUnknown {
		switch {
		case score >= 9:
			sev = sevCritical
		case score >= 7:
			sev = sevHigh
		case score >= 4:
			sev = sevMedium
		case score > 0:
			sev = sevLow
		}
	}
	return sev, score
}

// cvss3 calculates the base score of a CVSS 3.0 or 3.1 vector, or 0.
// https://www.first.org/cvss/v3.1/specification-document (section 7.1)
func cvss3(vector string) float64 {
	rest, ok := strings.CutPrefix(vector, "CVSS:3.")
	if !ok || len(rest) < 2 {
		return 0
	}
	m := map[string]string{}
	for _, part := range strings.Split(rest[2:], "/") {
		k, v, _ := strings.Cut(part, ":")
		m[k] = v
	}
	changed := m["S"] == "C"
	weights := map[string]map[string]float64{
		"AV": {"N": .85, "A": .62, "L": .55, "P": .2},
		"AC": {"L": .77, "H": .44},
		"PR": {"N": .85, "L": .62, "H": .27},
		"UI": {"N": .85, "R": .62},
		"C":  {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0},
	}
	if changed {
		weights["PR"] = map[string]float64{"N": .85, "L": .68, "H": .5}
	}
	w := map[string]float64{}
	for k, values := range weights {
		v, ok := values[m[k]]
		if !ok {
			return 0
		}
		w[k] = v
	}
	iss := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0
	}
	score := impact + 8.22*w["AV"]*w["AC"]*w["PR"]*w["UI"]
	if changed {
		score *= 1.08
	}
	// Round up to one decimal, as the specification defines it.
	n := math.Round(min(score, 10) * 100000)
	if math.Mod(n, 10000) == 0 {
		return n / 100000
	}
	return (math.Floor(n/10000) + 1) / 10
}

// --- storage ----------------------------------------------------------------

// advisories downloads and stores the data.
type advisories struct {
	url    string
	path   string // of the database
	client *http.Client
	wake   chan struct{}

	refreshMu sync.Mutex // one refresh, or turning off, at a time

	mu       sync.RWMutex
	db       *sql.DB // nil: turned off
	cancel   context.CancelFunc
	progress *advisoryProgress
	force    bool

	version atomic.Uint64 // changes with the data
}

type advisoryProgress struct {
	source  *advisorySource
	zip     *remoteZip
	expect  atomic.Int64 // bytes
	started int64
}

func newAdvisories(opt Options) (*advisories, error) {
	base := strings.TrimRight(cmp.Or(opt.AdvisoryURL, DefaultAdvisoryURL), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("advisory URL %q: want an http or https address", base)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = time.Minute
	return &advisories{url: base, path: filepath.Join(opt.DataDir, advisoriesFile), client: &http.Client{Transport: tr}, wake: make(chan struct{}, 1)}, nil
}

func (a *advisories) open() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db != nil {
		return nil
	}
	// The cache keeps inserts into the large table off the disk.
	db, err := sql.Open("sqlite", "file:"+a.path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-32768)")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(3) // one writer; readers carry on beside it
	db.SetMaxIdleConns(1)
	if _, err := db.Exec(advisorySchema); err != nil {
		db.Close()
		return fmt.Errorf("open %s: %w", a.path, err)
	}
	a.db = db
	a.version.Add(1)
	return nil
}

// remove closes and deletes the database.
func (a *advisories) remove() error {
	a.mu.Lock()
	if a.cancel != nil {
		a.cancel()
	}
	a.mu.Unlock()
	a.refreshMu.Lock() // wait for a running import to stop
	defer a.refreshMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db != nil {
		a.db.Close()
		a.db = nil
	}
	a.version.Add(1)
	var errs []error
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(a.path + suffix); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *advisories) handle() *sql.DB {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.db
}

func (a *advisories) poke(force bool) {
	a.mu.Lock()
	a.force = a.force || force
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

type sourceState struct {
	etag, err                        string
	dataDate, refreshedAt, checkedAt int64
	downloaded                       int64
	releases                         []string
}

func sourceStates(db *sql.DB) (map[string]*sourceState, error) {
	rows, err := db.Query(`SELECT key, etag, error, data_date, refreshed_at, checked_at, downloaded, releases FROM sources`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*sourceState{}
	for rows.Next() {
		var key, releases string
		st := &sourceState{}
		if err := rows.Scan(&key, &st.etag, &st.err, &st.dataDate, &st.refreshedAt, &st.checkedAt, &st.downloaded, &releases); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(releases), &st.releases)
		out[key] = st
	}
	return out, rows.Err()
}

// run refreshes what is due until ctx ends. wanted returns the releases that
// endpoints run, by source.
func (a *advisories) run(ctx context.Context, wanted func() map[string][]string) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		a.refreshDue(ctx, wanted())
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-t.C:
		}
	}
}

func (a *advisories) refreshDue(ctx context.Context, wanted map[string][]string) {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	a.mu.Lock()
	db, force := a.db, a.force
	a.force = false
	ctx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.mu.Unlock()
	defer cancel()
	if db == nil {
		return
	}
	states, err := sourceStates(db)
	if err != nil {
		log.Printf("advisories: %v", err)
		return
	}
	for _, src := range advisorySources {
		releases := wanted[src.key]
		if len(releases) == 0 || ctx.Err() != nil {
			continue
		}
		st := cmp.Or(states[src.key], &sourceState{})
		isNew := slices.ContainsFunc(releases, func(r string) bool { return !slices.Contains(st.releases, r) })
		wait := advisoryEvery
		if st.err != "" {
			wait, isNew = advisoryRetry, false
		}
		if !force && !isNew && time.Since(time.Unix(st.checkedAt, 0)) < wait {
			continue
		}
		err := a.refresh(ctx, db, src, st, releases)
		if ctx.Err() != nil {
			return // turned off, or shutting down: not a failure
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			log.Printf("advisories for %s: %v", src.label, err)
		}
		if _, err := db.Exec(`INSERT INTO sources(key, checked_at, error) VALUES(?1,?2,?3)
		   ON CONFLICT(key) DO UPDATE SET checked_at=?2, error=?3, refreshed_at=iif(?3='', ?2, refreshed_at)`, src.key, now(), msg); err != nil {
			log.Printf("advisories: %v", err)
		}
	}
}

// refresh brings one source up to date, in a single transaction. If anything
// fails, the previous data stays.
func (a *advisories) refresh(ctx context.Context, db *sql.DB, src *advisorySource, st *sourceState, releases []string) error {
	z := &remoteZip{client: a.client, url: a.url + "/" + url.PathEscape(src.ecosystem) + "/all.zip"}
	p := &advisoryProgress{source: src, zip: z, started: now()}
	a.mu.Lock()
	a.progress = p
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.progress = nil
		a.mu.Unlock()
	}()
	if err := z.head(ctx); err != nil {
		return err
	}
	// Files that haven't changed aren't read again, so a release that wasn't
	// imported before means starting over.
	full := false
	keep := slices.Clone(st.releases)
	for _, r := range releases {
		if !slices.Contains(keep, r) {
			keep, full = append(keep, r), true
		}
	}
	if !full && st.etag == z.etag {
		return nil
	}
	if full { // a good time to drop releases nobody runs any more
		keep = slices.Clone(releases)
	}
	slices.Sort(keep)
	if err := z.readDirectory(ctx); err != nil {
		return err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	im := &importer{tx: tx, src: src, wanted: map[string]bool{}}
	for _, r := range keep {
		im.wanted[r] = true
	}
	files, err := im.prepare(z.files, full)
	if err != nil {
		return err
	}
	_, expect := zipRuns(files)
	p.expect.Store(expect + z.bytes.Load())
	if err := im.run(ctx, z, files); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO sources(key, etag, data_date, refreshed_at, downloaded, releases) VALUES(?,?,?,?,?,?)
	   ON CONFLICT(key) DO UPDATE SET etag=excluded.etag, data_date=excluded.data_date, refreshed_at=excluded.refreshed_at,
	     downloaded=excluded.downloaded, releases=excluded.releases`,
		src.key, z.etag, max(z.date.Unix(), 0), now(), z.bytes.Load(), mustJSON(keep)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.version.Add(1)
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	log.Printf("advisories for %s: %d of %d records read, %d MB downloaded in %ds", src.label, len(files), im.total, z.bytes.Load()>>20, now()-p.started)
	return nil
}

// importer writes one source's changes.
type importer struct {
	tx     *sql.Tx
	src    *advisorySource
	wanted map[string]bool
	total  int // records in the archive

	releases, packages map[string]int64
	bits               map[int64]int64
	rows               int
}

// prepare removes outdated records and returns the files to read.
func (im *importer) prepare(all []zipFile, full bool) ([]zipFile, error) {
	type stored struct {
		id        int64
		crc, size int64
	}
	have := map[string]stored{}
	if full {
		for _, q := range []string{`DELETE FROM affected WHERE release IN (SELECT id FROM releases WHERE source=?)`, `DELETE FROM records WHERE source=?`} {
			if _, err := im.tx.Exec(q, im.src.key); err != nil {
				return nil, err
			}
		}
	} else {
		rows, err := im.tx.Query(`SELECT id, name, crc, size FROM records WHERE source=?`, im.src.key)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var r stored
			if err := rows.Scan(&r.id, &name, &r.crc, &r.size); err != nil {
				return nil, err
			}
			have[name] = r
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		rows.Close()
	}

	var files []zipFile
	for _, f := range all {
		if !strings.HasPrefix(f.name, im.src.prefix) || !strings.HasSuffix(f.name, ".json") {
			continue
		}
		im.total++
		if r, ok := have[f.name]; ok && r.crc == int64(f.crc) && r.size == f.size {
			delete(have, f.name)
			continue
		}
		files = append(files, f)
	}
	if im.total == 0 {
		return nil, errors.New("the archive has none of the expected records")
	}
	// What is left was changed or removed.
	if len(have) > 0 {
		if _, err := im.tx.Exec(`CREATE TEMP TABLE IF NOT EXISTS gone (id INTEGER PRIMARY KEY)`); err != nil {
			return nil, err
		}
		insert, err := im.tx.Prepare(`INSERT INTO temp.gone VALUES(?)`)
		if err != nil {
			return nil, err
		}
		defer insert.Close()
		for _, r := range have {
			if _, err := insert.Exec(r.id); err != nil {
				return nil, err
			}
		}
		for _, q := range []string{`DELETE FROM affected WHERE record IN (SELECT id FROM temp.gone)`, `DELETE FROM records WHERE id IN (SELECT id FROM temp.gone)`, `DELETE FROM temp.gone`} {
			if _, err := im.tx.Exec(q); err != nil {
				return nil, err
			}
		}
	}

	var err error
	if im.releases, err = loadIDs(im.tx, `SELECT name, id FROM releases WHERE source=?`, im.src.key); err != nil {
		return nil, err
	}
	im.bits = releaseBits(im.releases)
	im.packages, err = loadIDs(im.tx, `SELECT name, id FROM packages`)
	return files, err
}

func loadIDs(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, query string, args ...any) (map[string]int64, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var name string
		var id int64
		if err := rows.Scan(&name, &id); err != nil {
			return nil, err
		}
		out[name] = id
	}
	return out, rows.Err()
}

// run downloads and parses files on several goroutines and stores them on
// this one, a few at a time, so memory use doesn't depend on the archive.
func (im *importer) run(ctx context.Context, z *remoteZip, files []zipFile) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	parsed := make(chan *advisory, 64)
	fetched := make(chan error, 1)
	go func() {
		err := z.fetch(ctx, files, func(f zipFile, data []byte) error {
			a, err := im.src.parse(f, data, im.wanted)
			if err != nil {
				return err
			}
			select {
			case parsed <- a:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		close(parsed)
		fetched <- err
	}()
	insertRecord, err := im.tx.Prepare(`INSERT INTO records(source, name, crc, size, published, releases, cves, severity, score, summary) VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer insertRecord.Close()
	insertRow, err := im.tx.Prepare(`INSERT INTO affected(release, package, record, n, introduced, fixed, last, severity, pro, module) VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer insertRow.Close()
	for a := range parsed {
		if err := im.store(a, insertRecord, insertRow); err != nil {
			cancel()
			for range parsed { // let the fetchers finish
			}
			return err
		}
	}
	return <-fetched
}

func (im *importer) store(a *advisory, insertRecord, insertRow *sql.Stmt) error {
	var mask int64
	for _, r := range a.releases {
		id, err := im.id(im.releases, r, `INSERT INTO releases(source, name) VALUES(?,?)`, im.src.key, r)
		if err != nil {
			return err
		}
		if im.bits[id] == 0 {
			im.bits = releaseBits(im.releases)
		}
		mask |= im.bits[id]
	}
	cves, summary := "", ""
	if len(a.rows) > 0 {
		cves, summary = strings.Join(a.cves, " "), a.summary
	}
	res, err := insertRecord.Exec(im.src.key, a.file.name, a.file.crc, a.file.size, a.published, mask, cves, a.severity, a.score, summary)
	if err != nil {
		return err
	}
	record, err := res.LastInsertId()
	if err != nil {
		return err
	}
	for n, r := range a.rows {
		pkg, err := im.id(im.packages, r.pkg, `INSERT INTO packages(name) VALUES(?)`, r.pkg)
		if err != nil {
			return err
		}
		if _, err := insertRow.Exec(im.releases[r.release], pkg, record, n, r.introduced, r.fixed, r.last, r.severity, r.pro, r.module); err != nil {
			return err
		}
	}
	if im.rows += len(a.rows); im.rows > maxSourceRows {
		return errors.New("too many affected packages in total")
	}
	return nil
}

func (im *importer) id(known map[string]int64, name, insert string, args ...any) (int64, error) {
	if id, ok := known[name]; ok {
		return id, nil
	}
	res, err := im.tx.Exec(insert, args...)
	if err != nil {
		return 0, err
	}
	known[name], err = res.LastInsertId()
	return known[name], err
}

// releaseBits numbers a source's releases, oldest first, for the releases
// column of its records. That column only serves to see which releases still
// get advisories.
func releaseBits(releases map[string]int64) map[int64]int64 {
	bits := map[int64]int64{}
	for i, id := range slices.Sorted(maps.Values(releases)) {
		bits[id] = 1 << (i % 63)
	}
	return bits
}
