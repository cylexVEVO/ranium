package server

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"ranium/internal/proto"
)

// Configuration checks. Agents run them and report every result; the server
// keeps the latest report of each endpoint and what has been accepted.
//
// Accepting a finding on one endpoint covers the problems it lists at that
// moment. If another one turns up, the finding is open again. Accepting a
// check for all endpoints covers whatever it finds (endpoint_id is empty).
const hardeningSchema = `
CREATE TABLE IF NOT EXISTS hardening_reports (
  endpoint_id TEXT PRIMARY KEY,
  checked_at INTEGER NOT NULL,
  results TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hardening_accepted (
  check_id TEXT NOT NULL, endpoint_id TEXT NOT NULL,
  evidence TEXT NOT NULL, more INTEGER NOT NULL,
  note TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (check_id, endpoint_id)
) WITHOUT ROWID;
`

// checkAccepted is the status of an accepted finding. Agents only know the
// other ones.
const checkAccepted = "accepted"

type hardeningResult struct {
	proto.CheckResult
	Since    int64       `json:"since"` // when the status last changed, as far as this server knows
	Accepted *acceptance `json:"accepted,omitempty"`
}

type acceptance struct {
	Note      string `json:"note"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	All       bool   `json:"all"` // for all endpoints

	evidence []string
	more     int
}

type acceptKey struct{ check, endpoint string }

type hardeningHost struct {
	CheckedAt int64
	Results   []hardeningResult
}

// --- storage ----------------------------------------------------------------

// SaveHardening replaces an endpoint's report.
func (s *Store) SaveHardening(endpointID string, rep *proto.HardeningReport) error {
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
	var old []hardeningResult
	var data string
	switch err := tx.QueryRow(`SELECT results FROM hardening_reports WHERE endpoint_id=?`, endpointID).Scan(&data); {
	case err == nil:
		_ = json.Unmarshal([]byte(data), &old)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	results := make([]hardeningResult, 0, len(rep.Results))
	for _, r := range rep.Results {
		hr := hardeningResult{CheckResult: r, Since: rep.CheckedAt}
		if i := slices.IndexFunc(old, func(o hardeningResult) bool { return o.ID == r.ID }); i >= 0 && old[i].Status == r.Status {
			hr.Since = old[i].Since
		}
		results = append(results, hr)
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO hardening_reports(endpoint_id, checked_at, results) VALUES(?,?,?)`, endpointID, rep.CheckedAt, mustJSON(results)); err != nil {
		return err
	}
	return tx.Commit()
}

// hardening returns the reports by endpoint, or only one endpoint's, with
// accepted findings marked as such.
func (s *Store) hardening(endpointID string) (map[string]*hardeningHost, error) {
	accepted, err := s.accepted()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT endpoint_id, checked_at, results FROM hardening_reports WHERE ?='' OR endpoint_id=?`, endpointID, endpointID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*hardeningHost{}
	for rows.Next() {
		var id, data string
		h := &hardeningHost{}
		if err := rows.Scan(&id, &h.CheckedAt, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &h.Results); err != nil {
			return nil, err
		}
		for i := range h.Results {
			r := &h.Results[i]
			if r.Status != proto.CheckFail {
				continue
			}
			if a := accepted[acceptKey{r.ID, ""}]; a != nil {
				r.Status, r.Accepted = checkAccepted, a
			} else if a := accepted[acceptKey{r.ID, id}]; a != nil && a.covers(r.CheckResult) {
				r.Status, r.Accepted = checkAccepted, a
			}
		}
		out[id] = h
	}
	return out, rows.Err()
}

func (a *acceptance) covers(r proto.CheckResult) bool {
	return r.More <= a.more && !slices.ContainsFunc(r.Evidence, func(e string) bool { return !slices.Contains(a.evidence, e) })
}

func (s *Store) accepted() (map[acceptKey]*acceptance, error) {
	rows, err := s.db.Query(`SELECT check_id, endpoint_id, evidence, more, note, created_by, created_at FROM hardening_accepted`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[acceptKey]*acceptance{}
	for rows.Next() {
		var k acceptKey
		var a acceptance
		var evidence string
		if err := rows.Scan(&k.check, &k.endpoint, &evidence, &a.more, &a.Note, &a.CreatedBy, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(evidence), &a.evidence)
		a.All = k.endpoint == ""
		out[k] = &a
	}
	return out, rows.Err()
}

func (s *Store) acceptFinding(k acceptKey, a acceptance) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO hardening_accepted(check_id, endpoint_id, evidence, more, note, created_by, created_at) VALUES(?,?,?,?,?,?,?)`,
		k.check, k.endpoint, mustJSON(a.evidence), a.more, a.Note, a.CreatedBy, a.CreatedAt)
	return err
}

func (s *Store) unacceptFinding(k acceptKey) error {
	_, err := s.db.Exec(`DELETE FROM hardening_accepted WHERE check_id=? AND endpoint_id=?`, k.check, k.endpoint)
	return err
}

// misconfigured counts the endpoints with open critical or high findings.
func (s *Store) misconfigured() (n int, err error) {
	hosts, err := s.hardening("")
	for _, h := range hosts {
		if slices.ContainsFunc(h.Results, func(r hardeningResult) bool {
			def, _ := proto.CheckByID(r.ID)
			return r.Status == proto.CheckFail && (def.Severity == "critical" || def.Severity == "high")
		}) {
			n++
		}
	}
	return n, err
}

// --- agent API --------------------------------------------------------------

func (s *Server) agentHardening(w http.ResponseWriter, r *http.Request) {
	var rep proto.HardeningReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&rep); err != nil {
		httpError(w, http.StatusBadRequest, "invalid report")
		return
	}
	checkHardening(&rep)
	err := s.st.SaveHardening(endpointOf(r), &rep)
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

// checkHardening applies the limits agents are expected to keep to, and drops
// checks this server doesn't know, which it couldn't describe.
func checkHardening(rep *proto.HardeningReport) {
	rep.CheckedAt = min(max(rep.CheckedAt, 0), now())
	seen := map[string]bool{}
	rep.Results = slices.DeleteFunc(rep.Results, func(r proto.CheckResult) bool {
		_, known := proto.CheckByID(r.ID)
		known = known && !seen[r.ID] && slices.Contains([]string{proto.CheckPass, proto.CheckFail, proto.CheckNA, proto.CheckUnknown}, r.Status)
		seen[r.ID] = true
		return !known
	})
	for i := range rep.Results {
		r := &rep.Results[i]
		r.Detail, r.More = proto.CleanField(r.Detail), max(r.More, 0)
		if n := len(r.Evidence); n > proto.MaxCheckEvidence {
			r.Evidence, r.More = r.Evidence[:proto.MaxCheckEvidence], r.More+n-proto.MaxCheckEvidence
		}
		for j := range r.Evidence {
			r.Evidence[j] = proto.CleanField(r.Evidence[j])
		}
	}
}

// --- console API ------------------------------------------------------------

var checkSeverities = []string{"critical", "high", "medium", "low"}

type checkSummary struct {
	proto.CheckDef
	Counts   map[string]int `json:"counts"`             // endpoints by status
	Accepted *acceptance    `json:"accepted,omitempty"` // for all endpoints
}

// listHardening lists every check with how many endpoints fail it, the most
// urgent first.
func (s *Server) listHardening(w http.ResponseWriter, r *http.Request) {
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}
	hosts, err := s.st.hardening("")
	if err != nil {
		serverError(w, err)
		return
	}
	accepted, err := s.st.accepted()
	if err != nil {
		serverError(w, err)
		return
	}
	counts := map[string]map[string]int{}
	affected := 0
	for _, h := range hosts {
		open := false
		for _, res := range h.Results {
			if counts[res.ID] == nil {
				counts[res.ID] = map[string]int{}
			}
			counts[res.ID][res.Status]++
			open = open || res.Status == proto.CheckFail
		}
		if open {
			affected++
		}
	}
	out := []checkSummary{}
	for _, def := range proto.Checks {
		if c := counts[def.ID]; c != nil {
			out = append(out, checkSummary{def, c, accepted[acceptKey{def.ID, ""}]})
		}
	}
	slices.SortStableFunc(out, func(a, b checkSummary) int {
		return cmp.Or(cmp.Compare(slices.Index(checkSeverities, a.Severity), slices.Index(checkSeverities, b.Severity)),
			cmp.Compare(b.Counts[proto.CheckFail], a.Counts[proto.CheckFail]))
	})
	eps = slices.DeleteFunc(eps, (*Endpoint).isDevice)
	outdated := 0
	for _, e := range eps {
		if e.Info.Hardening == 0 {
			outdated++
		}
	}
	writeJSON(w, map[string]any{"checks": out, "endpoints": len(eps), "reporting": len(hosts), "outdated": outdated, "affected": affected})
}

// hardeningDetail describes one check and its result on every endpoint.
func (s *Server) hardeningDetail(w http.ResponseWriter, r *http.Request) {
	def, ok := proto.CheckByID(r.PathValue("check"))
	if !ok {
		httpError(w, http.StatusNotFound, "there is no such check")
		return
	}
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}
	hosts, err := s.st.hardening("")
	if err != nil {
		serverError(w, err)
		return
	}
	accepted, err := s.st.accepted()
	if err != nil {
		serverError(w, err)
		return
	}
	type endpointResult struct {
		Endpoint  epRef           `json:"endpoint"`
		Online    bool            `json:"online"`
		CheckedAt int64           `json:"checked_at"`
		Result    hardeningResult `json:"result"`
	}
	list := []endpointResult{}
	for _, e := range eps { // by hostname
		h := hosts[e.ID]
		if h == nil {
			continue
		}
		for _, res := range h.Results {
			if res.ID == def.ID {
				list = append(list, endpointResult{epRef{ID: e.ID, Hostname: e.Hostname}, e.Online, h.CheckedAt, res})
			}
		}
	}
	order := []string{proto.CheckFail, proto.CheckUnknown, checkAccepted, proto.CheckPass, proto.CheckNA}
	slices.SortStableFunc(list, func(a, b endpointResult) int {
		return cmp.Compare(slices.Index(order, a.Result.Status), slices.Index(order, b.Result.Status))
	})
	writeJSON(w, map[string]any{"check": def, "endpoints": list, "accepted": accepted[acceptKey{def.ID, ""}]})
}

// endpointHardening lists one endpoint's results. checked_at is 0 if it has
// never reported any.
func (s *Server) endpointHardening(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hosts, err := s.st.hardening(id)
	if err != nil {
		serverError(w, err)
		return
	}
	type item struct {
		proto.CheckDef
		Result hardeningResult `json:"result"`
	}
	out := struct {
		CheckedAt int64  `json:"checked_at"`
		Items     []item `json:"items"`
	}{Items: []item{}}
	if h := hosts[id]; h != nil {
		out.CheckedAt = h.CheckedAt
		for _, res := range h.Results {
			if def, ok := proto.CheckByID(res.ID); ok {
				out.Items = append(out.Items, item{def, res})
			}
		}
	}
	slices.SortStableFunc(out.Items, func(a, b item) int {
		return cmp.Compare(slices.Index(checkSeverities, a.Severity), slices.Index(checkSeverities, b.Severity))
	})
	writeJSON(w, out)
}

type acceptReq struct {
	EndpointID string `json:"endpoint_id"` // empty: all endpoints
	Note       string `json:"note"`
	// Evidence is what the user was shown for the endpoint, so that they don't
	// accept something that has turned up since.
	Evidence []string `json:"evidence"`
}

func (s *Server) acceptFinding(w http.ResponseWriter, r *http.Request) {
	def, ok := proto.CheckByID(r.PathValue("check"))
	if !ok {
		httpError(w, http.StatusNotFound, "there is no such check")
		return
	}
	var req acceptReq
	if !readJSON(w, r, &req) {
		return
	}
	a := acceptance{Note: strings.TrimSpace(req.Note), CreatedBy: userOf(r), CreatedAt: now(), evidence: []string{}}
	if len(a.Note) > 500 {
		httpError(w, http.StatusBadRequest, "the reason is too long")
		return
	}
	if req.EndpointID != "" {
		hosts, err := s.st.hardening(req.EndpointID)
		if err != nil {
			serverError(w, err)
			return
		}
		var res *hardeningResult
		if h := hosts[req.EndpointID]; h != nil {
			if i := slices.IndexFunc(h.Results, func(x hardeningResult) bool { return x.ID == def.ID }); i >= 0 {
				res = &h.Results[i]
			}
		}
		if res == nil || res.Status != proto.CheckFail {
			httpError(w, http.StatusConflict, "the endpoint no longer has this finding")
			return
		}
		if !slices.Equal(res.Evidence, req.Evidence) {
			httpError(w, http.StatusConflict, "the finding has changed: look at it again before accepting it")
			return
		}
		a.evidence, a.more = res.Evidence, res.More
	}
	if err := s.st.acceptFinding(acceptKey{def.ID, req.EndpointID}, a); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) unacceptFinding(w http.ResponseWriter, r *http.Request) {
	var req acceptReq
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.st.unacceptFinding(acceptKey{r.PathValue("check"), req.EndpointID}); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
