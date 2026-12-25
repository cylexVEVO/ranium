package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"ranium/internal/proto"
)

// Version is set at build time with -ldflags "-X ranium/internal/server.Version=...".
var Version = "dev"

// Server updates. The server looks for new GitHub releases itself, but it runs
// unprivileged and cannot replace its own binary. To install one it creates a
// request file in its data directory. A root helper set up by install.sh
// watches for that file, installs the latest release, and reports back through
// files in a directory only root can write. The request carries no data, so
// the server has no say in what the helper runs.
const (
	DefaultUpdateRepo = "cylexVEVO/ranium"

	updateRequestFile = "update-request" // in the data directory; removed by the helper when it starts
	updateReadyFile   = "server-ready"   // in the data directory; tells the helper that this server came up

	updateCheckEvery  = 6 * time.Hour
	updateCheckRetry  = 30 * time.Minute
	updatePickupWait  = time.Minute      // the helper starts within seconds
	updateRunTimeout  = 30 * time.Minute // same as the helper's service timeout
	maxUpdateLogBytes = 64 << 10
)

const (
	updateIdle      = "idle"
	updateRequested = "requested"
	updateRunning   = "running"
	updateFailed    = "failed"
)

var updateRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

type updater struct {
	repo    string // empty: checks are off
	api     string
	dataDir string
	dir     string // the helper's status directory; empty if there is no helper
	client  *http.Client

	mu        sync.Mutex
	latest    string
	published int64
	checkedAt int64
	checkErr  string
	pickupErr string
}

func newUpdater(opt Options) (*updater, error) {
	u := &updater{
		repo: opt.UpdateRepo, api: "https://api.github.com", dataDir: opt.DataDir, dir: opt.UpdaterDir,
		client: &http.Client{Timeout: 20 * time.Second},
	}
	if u.repo == "off" {
		u.repo = ""
	}
	if u.repo != "" && !updateRepoRe.MatchString(u.repo) {
		return nil, fmt.Errorf("update repository %q: want owner/name, or \"off\"", u.repo)
	}
	return u, nil
}

// --- versions ---------------------------------------------------------------

var (
	versionRe = regexp.MustCompile(`^v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]+))?$`)
	// What git describe appends for a build from later commits or a modified tree.
	describeRe = regexp.MustCompile(`(?:^|-)(?:\d+-g[0-9a-f]+(?:-dirty)?|dirty)$`)
)

// newerRelease reports whether release latest is newer than the build cur. It
// is false when cur isn't based on a release, such as "dev" or a commit hash.
func newerRelease(latest, cur string) bool {
	l, c := versionRe.FindStringSubmatch(latest), versionRe.FindStringSubmatch(cur)
	if l == nil || c == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		a, _ := strconv.Atoi(l[i])
		b, _ := strconv.Atoi(c[i])
		if a != b {
			return a > b
		}
	}
	// Same number: only a final release following its pre-release is newer.
	return l[4] == "" && describeRe.ReplaceAllString(c[4], "") != ""
}

// --- checking ---------------------------------------------------------------

func (u *updater) run(ctx context.Context) {
	if u.repo == "" {
		return
	}
	for {
		wait := updateCheckEvery
		if err := u.check(ctx); err != nil && ctx.Err() == nil {
			log.Printf("update check: %v", err)
			wait = updateCheckRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (u *updater) check(ctx context.Context) error {
	tag, published, err := u.fetchLatest(ctx)
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.checkErr = err.Error()
		return err
	}
	u.latest, u.published, u.checkedAt, u.checkErr = tag, published, now(), ""
	return nil
}

func (u *updater) fetchLatest(ctx context.Context) (tag string, published int64, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.api+"/repos/"+u.repo+"/releases/latest", nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ranium-server")
	res, err := u.client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("could not reach GitHub: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("GitHub answered %s", res.Status)
	}
	var rel struct {
		Tag       string    `json:"tag_name"`
		Published time.Time `json:"published_at"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&rel); err != nil {
		return "", 0, fmt.Errorf("unexpected answer from GitHub: %w", err)
	}
	if !versionRe.MatchString(rel.Tag) {
		return "", 0, errors.New("the latest GitHub release has no usable version number")
	}
	return rel.Tag, rel.Published.Unix(), nil
}

// available returns the release to update to, or "".
func (u *updater) available() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if newerRelease(u.latest, Version) {
		return u.latest
	}
	return ""
}

// --- installing -------------------------------------------------------------

func (u *updater) requestPath() string { return filepath.Join(u.dataDir, updateRequestFile) }

// progress reports what the helper is doing or how its last run failed.
func (u *updater) progress() (state, message string) {
	if u.dir == "" {
		return updateIdle, ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if fi, err := os.Stat(u.requestPath()); err == nil {
		if time.Since(fi.ModTime()) < updatePickupWait {
			return updateRequested, ""
		}
		// Withdraw it, so that the update doesn't start by surprise later.
		_ = os.Remove(u.requestPath())
		u.pickupErr = "The update helper did not start. Check the ranium-update service on the server."
	}
	if u.pickupErr != "" {
		return updateFailed, u.pickupErr
	}
	b, err := os.ReadFile(filepath.Join(u.dir, "status"))
	if err != nil {
		return updateIdle, ""
	}
	v := map[string]string{}
	for line := range strings.Lines(string(b)) {
		if k, val, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			v[k] = val
		}
	}
	switch v["state"] {
	case updateRunning:
		started, _ := strconv.ParseInt(v["started"], 10, 64)
		if now()-started > int64(updateRunTimeout.Seconds()) {
			return updateFailed, "The update was interrupted."
		}
		return updateRunning, ""
	case updateFailed:
		return updateFailed, v["message"]
	}
	return updateIdle, ""
}

func (u *updater) log() string {
	f, err := os.Open(filepath.Join(u.dir, "log"))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxUpdateLogBytes))
	return strings.ToValidUTF8(string(b), "")
}

func (u *updater) request() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.pickupErr = ""
	return os.WriteFile(u.requestPath(), nil, 0o600)
}

// Ready tells the update helper that this server came up. Without it, the
// helper puts the previous version back.
func (s *Server) Ready() {
	if s.upd.dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(s.upd.dataDir, updateReadyFile), []byte(Version+"\n"), 0o600); err != nil {
		log.Printf("server update: %v", err)
	}
}

// --- API --------------------------------------------------------------------

type updateView struct {
	Version     string `json:"version"`
	Checks      bool   `json:"checks"` // looking for releases is on
	Comparable  bool   `json:"comparable"`
	Latest      string `json:"latest,omitempty"`
	URL         string `json:"url,omitempty"`
	PublishedAt int64  `json:"published_at,omitempty"`
	Available   bool   `json:"available"`
	CheckedAt   int64  `json:"checked_at,omitempty"`
	CheckError  string `json:"check_error,omitempty"`
	CanInstall  bool   `json:"can_install"`
	Command     string `json:"command,omitempty"` // to update by hand
	State       string `json:"state"`
	Message     string `json:"message,omitempty"`
	Log         string `json:"log,omitempty"`
	AgentJobs   int    `json:"agent_jobs"` // unfinished agent updates, which a new agent build breaks
}

func (s *Server) updateView() (updateView, error) {
	u := s.upd
	v := updateView{Version: Version, Checks: u.repo != "", Comparable: versionRe.MatchString(Version), CanInstall: u.dir != "", Available: u.available() != ""}
	v.State, v.Message = u.progress()
	if v.State == updateRunning || v.State == updateFailed {
		v.Log = u.log()
	}
	u.mu.Lock()
	v.Latest, v.PublishedAt, v.CheckedAt, v.CheckError = u.latest, u.published, u.checkedAt, u.checkErr
	u.mu.Unlock()
	if u.repo != "" {
		v.Command = "curl -fsSL https://raw.githubusercontent.com/" + u.repo + "/main/install.sh | sudo sh"
		if v.Latest != "" {
			v.URL = "https://github.com/" + u.repo + "/releases/tag/" + v.Latest
		}
	}
	var err error
	v.AgentJobs, err = s.st.unfinishedJobs(proto.JobUpdateAgent)
	return v, err
}

func (s *Store) unfinishedJobs(kind string) (n int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FROM jobs j JOIN actions a ON a.id=j.action_id
	   WHERE a.kind=? AND j.status IN ('pending','queued','running')`, kind).Scan(&n)
	return n, err
}

func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request) {
	v, err := s.updateView()
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, v)
}

func (s *Server) checkUpdate(w http.ResponseWriter, r *http.Request) {
	if s.upd.repo == "" {
		httpError(w, http.StatusConflict, "update checks are turned off")
		return
	}
	if err := s.upd.check(r.Context()); err != nil {
		httpError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.getUpdate(w, r)
}

func (s *Server) startUpdate(w http.ResponseWriter, r *http.Request) {
	tag := s.upd.available()
	state, _ := s.upd.progress()
	switch {
	case s.upd.dir == "":
		httpError(w, http.StatusConflict, "this server was not set up by install.sh, so it can't be updated from the console")
		return
	case state == updateRequested || state == updateRunning:
		httpError(w, http.StatusConflict, "an update is already in progress")
		return
	case tag == "":
		httpError(w, http.StatusConflict, "no newer release is available")
		return
	}
	if err := s.upd.request(); err != nil {
		serverError(w, err)
		return
	}
	log.Printf("server update from %s to %s requested by %s", Version, tag, userOf(r))
	s.getUpdate(w, r)
}
