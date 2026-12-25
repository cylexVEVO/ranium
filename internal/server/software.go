package server

import (
	"cmp"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math/bits"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"ranium/internal/proto"
)

// Software inventory.
//
// Endpoints of one distribution have mostly the same packages, so each
// distinct package is stored once and an endpoint holds a list of item ids.
// The lists are packed into one value per endpoint: rows of (endpoint, item)
// would run into the millions, and every report would have to rewrite
// thousands of them.
//
// Queries go to an index in memory rather than to SQLite, whose only
// connection they would otherwise block. The index is loaded at start and
// changes together with the tables.
const softwareSchema = `
CREATE TABLE IF NOT EXISTS software_items (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, arch TEXT NOT NULL,
  source TEXT NOT NULL, source_version TEXT NOT NULL, publisher TEXT NOT NULL, module TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS software_hosts (
  endpoint_id TEXT PRIMARY KEY,
  hash TEXT NOT NULL,
  kind TEXT NOT NULL,
  platform TEXT NOT NULL,
  platform_version TEXT NOT NULL,
  collected_at INTEGER NOT NULL,
  changed_at INTEGER NOT NULL,
  truncated INTEGER NOT NULL,
  items BLOB NOT NULL
);
`

const maxSoftwareBody = 24 << 20 // enough for MaxSoftwareItems with long names

type softwareKey struct {
	kind string
	proto.Software
}

type softwareItem struct {
	id int64
	softwareKey
	search string // lower-case name, source and publisher
	hosts  bitset // slots of the endpoints that have it
}

type softwareHost struct {
	EndpointID      string
	Hash            string
	Kind            string
	Platform        string
	PlatformVersion string
	CollectedAt     int64
	ChangedAt       int64 // when this list was first received
	Truncated       bool

	slot  int
	items []*softwareItem // by id
}

type softwareIndex struct {
	mu     sync.RWMutex
	items  map[softwareKey]*softwareItem
	hosts  map[string]*softwareHost
	slots  []*softwareHost // nil: free
	nextID int64
	gen    uint64 // counts changes to what is installed where
}

// bitset is a set of small integers.
type bitset []uint64

func (b *bitset) set(i int) {
	for len(*b) <= i/64 {
		*b = append(*b, 0)
	}
	(*b)[i/64] |= 1 << (i % 64)
}

func (b bitset) clear(i int) {
	if i/64 < len(b) {
		b[i/64] &^= 1 << (i % 64)
	}
}

func (b bitset) has(i int) bool { return i/64 < len(b) && b[i/64]&(1<<(i%64)) != 0 }

func (b *bitset) or(o bitset) {
	for len(*b) < len(o) {
		*b = append(*b, 0)
	}
	for i, w := range o {
		(*b)[i] |= w
	}
}

func (b bitset) count() (n int) {
	for _, w := range b {
		n += bits.OnesCount64(w)
	}
	return n
}

func (b bitset) each(f func(int)) {
	for i, w := range b {
		for ; w != 0; w &= w - 1 {
			f(i*64 + bits.TrailingZeros64(w))
		}
	}
}

// --- storage ----------------------------------------------------------------

func (s *Store) loadSoftware() error {
	x := &s.sw
	x.items, x.hosts, x.nextID = map[softwareKey]*softwareItem{}, map[string]*softwareHost{}, 1
	byID := map[int64]*softwareItem{}
	rows, err := s.db.Query(`SELECT id, kind, name, version, arch, source, source_version, publisher, module FROM software_items`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var k softwareKey
		if err := rows.Scan(&id, &k.kind, &k.Name, &k.Version, &k.Arch, &k.Source, &k.SourceVersion, &k.Publisher, &k.Module); err != nil {
			return err
		}
		byID[id] = newSoftwareItem(id, k)
		x.items[k] = byID[id]
		x.nextID = max(x.nextID, id+1)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	hrows, err := s.db.Query(`SELECT endpoint_id, hash, kind, platform, platform_version, collected_at, changed_at, truncated, items FROM software_hosts`)
	if err != nil {
		return err
	}
	defer hrows.Close()
	for hrows.Next() {
		h := &softwareHost{}
		var packed []byte
		if err := hrows.Scan(&h.EndpointID, &h.Hash, &h.Kind, &h.Platform, &h.PlatformVersion, &h.CollectedAt, &h.ChangedAt, &h.Truncated, &packed); err != nil {
			return err
		}
		ids, ok := unpackIDs(packed)
		for _, id := range ids {
			it := byID[id]
			if it == nil {
				ok = false
				continue
			}
			h.items = append(h.items, it)
		}
		if !ok {
			h.Hash = "" // damaged: the agent will be asked for it again
		}
		x.place(h)
	}
	return hrows.Err()
}

func newSoftwareItem(id int64, k softwareKey) *softwareItem {
	return &softwareItem{id: id, softwareKey: k, search: strings.ToLower(k.Name + "\n" + k.Source + "\n" + k.Publisher)}
}

// place adds h, replacing the endpoint's previous entry.
func (x *softwareIndex) place(h *softwareHost) {
	if old := x.hosts[h.EndpointID]; old != nil {
		x.remove(old)
	}
	h.slot = slices.Index(x.slots, nil)
	if h.slot < 0 {
		h.slot = len(x.slots)
		x.slots = append(x.slots, nil)
	}
	x.slots[h.slot] = h
	x.hosts[h.EndpointID] = h
	for _, it := range h.items {
		it.hosts.set(h.slot)
	}
	x.gen++
}

func (x *softwareIndex) remove(h *softwareHost) {
	for _, it := range h.items {
		it.hosts.clear(h.slot)
	}
	x.slots[h.slot] = nil
	delete(x.hosts, h.EndpointID)
	x.gen++
}

// forget drops a deleted endpoint. Items nobody has any more are removed by
// the next pruneSoftware.
func (x *softwareIndex) forget(endpointID string) {
	if h := x.hosts[endpointID]; h != nil {
		x.remove(h)
	}
}

// packIDs stores ascending ids as varint differences.
func packIDs(items []*softwareItem) []byte {
	b := make([]byte, 0, 2*len(items))
	var prev int64
	for _, it := range items {
		b = binary.AppendUvarint(b, uint64(it.id-prev))
		prev = it.id
	}
	return b
}

func unpackIDs(b []byte) (ids []int64, ok bool) {
	var prev int64
	for len(b) > 0 {
		d, n := binary.Uvarint(b)
		if n <= 0 {
			return ids, false
		}
		prev += int64(d)
		ids = append(ids, prev)
		b = b[n:]
	}
	return ids, true
}

// WantSoftware reports whether the agent should send its software list,
// because the server has none or a different one. It also notes that an
// unchanged list was collected again.
func (s *Store) WantSoftware(endpointID string, st *proto.SoftwareStatus) (bool, error) {
	if st == nil || st.Hash == "" {
		return false, nil
	}
	s.sw.mu.RLock()
	h := s.sw.hosts[endpointID]
	same := h != nil && h.Hash == st.Hash
	newer := same && st.CollectedAt > h.CollectedAt
	s.sw.mu.RUnlock()
	if !newer {
		return !same, nil
	}
	s.sw.mu.Lock()
	defer s.sw.mu.Unlock()
	if _, err := s.db.Exec(`UPDATE software_hosts SET collected_at=? WHERE endpoint_id=? AND hash=?`, st.CollectedAt, endpointID, st.Hash); err != nil {
		return false, err
	}
	if h := s.sw.hosts[endpointID]; h != nil && h.Hash == st.Hash {
		h.CollectedAt = st.CollectedAt
	}
	return false, nil
}

// SaveSoftware replaces an endpoint's software list.
func (s *Store) SaveSoftware(endpointID string, rep *proto.SoftwareReport) error {
	x := &s.sw
	x.mu.Lock() // always before the connection, so the two can't deadlock
	defer x.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The endpoint may have been deleted while the report was under way.
	var one int
	if err := tx.QueryRow(`SELECT 1 FROM endpoints WHERE id=?`, endpointID).Scan(&one); err != nil {
		return err
	}

	h := &softwareHost{EndpointID: endpointID, Hash: rep.Hash, Kind: rep.Kind, Platform: rep.Platform, PlatformVersion: rep.PlatformVersion,
		CollectedAt: rep.CollectedAt, ChangedAt: now(), Truncated: rep.Truncated}
	insert, err := tx.Prepare(`INSERT INTO software_items(id, kind, name, version, arch, source, source_version, publisher, module) VALUES(?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer insert.Close()
	next := x.nextID
	seen := make(map[softwareKey]bool, len(rep.Items))
	for _, sw := range rep.Items {
		k := softwareKey{rep.Kind, sw}
		if seen[k] {
			continue
		}
		seen[k] = true
		it := x.items[k]
		if it == nil {
			it = newSoftwareItem(next, k)
			next++
			if _, err := insert.Exec(it.id, k.kind, k.Name, k.Version, k.Arch, k.Source, k.SourceVersion, k.Publisher, k.Module); err != nil {
				return err
			}
		}
		h.items = append(h.items, it)
	}
	slices.SortFunc(h.items, func(a, b *softwareItem) int { return cmp.Compare(a.id, b.id) })
	if _, err := tx.Exec(`INSERT OR REPLACE INTO software_hosts(endpoint_id, hash, kind, platform, platform_version, collected_at, changed_at, truncated, items)
	   VALUES(?,?,?,?,?,?,?,?,?)`, h.EndpointID, h.Hash, h.Kind, h.Platform, h.PlatformVersion, h.CollectedAt, h.ChangedAt, h.Truncated, packIDs(h.items)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	x.nextID = next
	for _, it := range h.items {
		x.items[it.softwareKey] = it
	}
	x.place(h)
	return nil
}

// pruneSoftware deletes items that no endpoint has any more.
func (s *Store) pruneSoftware() error {
	x := &s.sw
	x.mu.Lock()
	defer x.mu.Unlock()
	var gone []*softwareItem
	for _, it := range x.items {
		if it.hosts.count() == 0 {
			gone = append(gone, it)
		}
		if len(gone) == 5000 { // the rest next time, to keep the lock short
			break
		}
	}
	if len(gone) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, it := range gone {
		if _, err := tx.Exec(`DELETE FROM software_items WHERE id=?`, it.id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, it := range gone {
		delete(x.items, it.softwareKey)
	}
	return nil
}

// --- agent API --------------------------------------------------------------

func (s *Server) agentSoftware(w http.ResponseWriter, r *http.Request) {
	var rep proto.SoftwareReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSoftwareBody)).Decode(&rep); err != nil && !errors.Is(err, io.EOF) {
		httpError(w, http.StatusBadRequest, "invalid software report")
		return
	}
	if err := checkSoftware(&rep); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.st.SaveSoftware(endpointOf(r), &rep)
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// checkSoftware applies the limits agents are expected to keep to.
func checkSoftware(rep *proto.SoftwareReport) error {
	switch rep.Kind {
	case proto.SoftwareDeb, proto.SoftwareRPM, proto.SoftwareAPK, proto.SoftwareWindows:
	default:
		return reqError("unknown kind of software")
	}
	if rep.Hash == "" || len(rep.Hash) > 64 {
		return reqError("invalid hash")
	}
	if len(rep.Items) > proto.MaxSoftwareItems {
		rep.Items, rep.Truncated = rep.Items[:proto.MaxSoftwareItems], true
	}
	rep.CollectedAt = min(max(rep.CollectedAt, 0), now())
	rep.Platform, rep.PlatformVersion = proto.CleanField(rep.Platform), proto.CleanField(rep.PlatformVersion)
	for i := range rep.Items {
		it := &rep.Items[i]
		for _, f := range []*string{&it.Name, &it.Version, &it.Arch, &it.Source, &it.SourceVersion, &it.Publisher, &it.Module} {
			*f = proto.CleanField(*f)
		}
	}
	rep.Items = slices.DeleteFunc(rep.Items, func(it proto.Software) bool { return it.Name == "" })
	return nil
}

// --- console API ------------------------------------------------------------

// softwareQuery is a search: every word must match.
type softwareQuery []string

func parseSoftwareQuery(q string) softwareQuery {
	words := strings.Fields(strings.ToLower(proto.CleanField(q)))
	return words[:min(len(words), 8)]
}

// match looks for each word in the name, source package or publisher. A word
// starting with a digit also matches versions that begin with it, so that
// "openssl 3.0" finds 3.0.13 but not 1.3.0.
func (q softwareQuery) match(it *softwareItem) bool {
	for _, w := range q {
		if strings.Contains(it.search, w) {
			continue
		}
		if w[0] < '0' || w[0] > '9' || !(strings.HasPrefix(it.Version, w) || strings.HasPrefix(stripEpoch(it.Version), w)) {
			return false
		}
	}
	return true
}

func stripEpoch(v string) string {
	if e, rest, ok := strings.Cut(v, ":"); ok && strings.Trim(e, "0123456789") == "" {
		return rest
	}
	return v
}

type versionCount struct {
	Version   string `json:"version"`
	Endpoints int    `json:"endpoints"`
}

type softwareGroup struct {
	Kind         string         `json:"kind"`
	Name         string         `json:"name"`
	Source       string         `json:"source,omitempty"`
	Publisher    string         `json:"publisher,omitempty"`
	Endpoints    int            `json:"endpoints"`
	VersionCount int            `json:"version_count"`
	Versions     []versionCount `json:"versions"` // the most common ones
}

func pageParams(r *http.Request) (offset, limit int) {
	offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return max(offset, 0), limit
}

func page[T any](all []T, offset, limit int) []T {
	offset = min(offset, len(all))
	return append([]T{}, all[offset:min(offset+limit, len(all))]...)
}

// listSoftware groups software across the fleet by name.
func (s *Server) listSoftware(w http.ResponseWriter, r *http.Request) {
	q := parseSoftwareQuery(r.URL.Query().Get("q"))
	kind := r.URL.Query().Get("kind")
	offset, limit := pageParams(r)
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}

	type key struct{ kind, name string }
	type group struct {
		hosts    bitset
		versions map[string]*bitset
		any      *softwareItem
	}
	x := &s.st.sw
	x.mu.RLock()
	groups := map[key]*group{}
	for _, it := range x.items {
		if (kind != "" && it.kind != kind) || it.hosts.count() == 0 || !q.match(it) {
			continue
		}
		g := groups[key{it.kind, it.Name}]
		if g == nil {
			g = &group{versions: map[string]*bitset{}}
			groups[key{it.kind, it.Name}] = g
		}
		if g.any == nil || it.id > g.any.id {
			g.any = it
		}
		g.hosts.or(it.hosts)
		v := g.versions[it.Version]
		if v == nil {
			v = &bitset{}
			g.versions[it.Version] = v
		}
		v.or(it.hosts)
	}
	reporting := len(x.hosts)
	kinds := map[string]int{}
	for _, h := range x.hosts {
		kinds[h.Kind]++
	}
	x.mu.RUnlock()

	out := make([]softwareGroup, 0, len(groups))
	for k, g := range groups {
		out = append(out, softwareGroup{Kind: k.kind, Name: k.name, Source: g.any.Source, Publisher: g.any.Publisher, Endpoints: g.hosts.count(), VersionCount: len(g.versions)})
	}
	slices.SortFunc(out, func(a, b softwareGroup) int {
		return cmp.Or(cmp.Compare(b.Endpoints, a.Endpoints), cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Kind, b.Kind))
	})
	total := len(out)
	out = page(out, offset, limit)
	for i := range out {
		g := groups[key{out[i].Kind, out[i].Name}]
		for v, hosts := range g.versions {
			out[i].Versions = append(out[i].Versions, versionCount{v, hosts.count()})
		}
		slices.SortFunc(out[i].Versions, func(a, b versionCount) int {
			return cmp.Or(cmp.Compare(b.Endpoints, a.Endpoints), cmp.Compare(b.Version, a.Version))
		})
		out[i].Versions = out[i].Versions[:min(3, len(out[i].Versions))]
	}
	writeJSON(w, map[string]any{"total": total, "items": out, "reporting": reporting, "endpoints": len(eps), "kinds": slices.Sorted(maps.Keys(kinds))})
}

type softwareRef struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Online      bool   `json:"online"`
	CollectedAt int64  `json:"collected_at"`
}

type softwareVersion struct {
	Version   string        `json:"version"`
	Arch      string        `json:"arch,omitempty"`
	Endpoints []softwareRef `json:"endpoints"`
}

// softwareDetail lists which endpoints have which version of one package.
func (s *Server) softwareDetail(w http.ResponseWriter, r *http.Request) {
	kind, name := r.URL.Query().Get("kind"), r.URL.Query().Get("name")
	refs, err := s.softwareRefs()
	if err != nil {
		serverError(w, err)
		return
	}
	type key struct{ version, arch string }
	vers := map[key]*bitset{}
	out := struct {
		Kind      string            `json:"kind"`
		Name      string            `json:"name"`
		Source    string            `json:"source,omitempty"`
		Publisher string            `json:"publisher,omitempty"`
		Versions  []softwareVersion `json:"versions"`
	}{Kind: kind, Name: name, Versions: []softwareVersion{}}
	x := &s.st.sw
	x.mu.RLock()
	for _, it := range x.items {
		if it.kind != kind || it.Name != name || it.hosts.count() == 0 {
			continue
		}
		out.Source, out.Publisher = it.Source, it.Publisher
		b := vers[key{it.Version, it.Arch}]
		if b == nil {
			b = &bitset{}
			vers[key{it.Version, it.Arch}] = b
		}
		b.or(it.hosts)
	}
	for k, hosts := range vers {
		v := softwareVersion{Version: k.version, Arch: k.arch}
		hosts.each(func(i int) {
			if ref, ok := refs[x.slots[i].EndpointID]; ok {
				ref.CollectedAt = x.slots[i].CollectedAt
				v.Endpoints = append(v.Endpoints, ref)
			}
		})
		if len(v.Endpoints) > 0 {
			sortRefs(v.Endpoints)
			out.Versions = append(out.Versions, v)
		}
	}
	x.mu.RUnlock()
	if len(out.Versions) == 0 {
		httpError(w, http.StatusNotFound, "no endpoint has this software")
		return
	}
	slices.SortFunc(out.Versions, func(a, b softwareVersion) int {
		return cmp.Or(cmp.Compare(len(b.Endpoints), len(a.Endpoints)), cmp.Compare(b.Version, a.Version), cmp.Compare(a.Arch, b.Arch))
	})
	writeJSON(w, out)
}

func sortRefs(refs []softwareRef) {
	slices.SortFunc(refs, func(a, b softwareRef) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname)), cmp.Compare(a.ID, b.ID))
	})
}

// softwareRefs returns every endpoint by id. Call it before locking the
// index, since it needs the database connection.
func (s *Server) softwareRefs() (map[string]softwareRef, error) {
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		return nil, err
	}
	return refsOf(eps), nil
}

func refOf(e *Endpoint) softwareRef {
	return softwareRef{ID: e.ID, Hostname: e.Hostname, Online: e.Online}
}

func refsOf(eps []*Endpoint) map[string]softwareRef {
	refs := make(map[string]softwareRef, len(eps))
	for _, e := range eps {
		if e.isDevice() {
			continue // devices have no software inventory
		}
		refs[e.ID] = refOf(e)
	}
	return refs
}

// endpointSoftware lists one endpoint's software. collected_at is 0 if it has
// never reported any.
func (s *Server) endpointSoftware(w http.ResponseWriter, r *http.Request) {
	q := parseSoftwareQuery(r.URL.Query().Get("q"))
	offset, limit := pageParams(r)
	out := struct {
		Kind        string           `json:"kind"`
		CollectedAt int64            `json:"collected_at"`
		ChangedAt   int64            `json:"changed_at"`
		Truncated   bool             `json:"truncated"`
		Count       int              `json:"count"` // everything installed
		Total       int              `json:"total"` // matching the search
		Items       []proto.Software `json:"items"`
	}{Items: []proto.Software{}}
	x := &s.st.sw
	x.mu.RLock()
	if h := x.hosts[r.PathValue("id")]; h != nil {
		out.Kind, out.CollectedAt, out.ChangedAt, out.Truncated, out.Count = h.Kind, h.CollectedAt, h.ChangedAt, h.Truncated, len(h.items)
		for _, it := range h.items {
			if q.match(it) {
				out.Items = append(out.Items, it.Software)
			}
		}
	}
	x.mu.RUnlock()
	slices.SortFunc(out.Items, func(a, b proto.Software) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Arch, b.Arch))
	})
	out.Total = len(out.Items)
	out.Items = page(out.Items, offset, limit)
	writeJSON(w, out)
}
