// Package server implements the Ranium management server and web console.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed web
var webFS embed.FS

type Options struct {
	PublicURL       string        // overrides the URL derived from requests (used in install commands)
	AgentsDir       string        // directory holding ranium-agent-<os>-<arch> binaries
	CheckinInterval time.Duration // how often agents report metrics
	MetricRetention time.Duration
	AdminPassword   string // if set, (re)sets the admin password at startup
	SecureCookies   bool
	TrustedProxies  []netip.Prefix // whose X-Forwarded-For is believed
	DataDir         string         // where update requests go (update.go)
	UpdateRepo      string         // GitHub owner/name to check for releases; empty or "off" disables it
	UpdaterDir      string         // status directory of the update helper; empty if there is none
	AdvisoryURL     string         // where to download security advisories; empty for OSV.dev
}

type Server struct {
	st    *Store
	opt   Options
	hub   *hub
	live  *liveHub
	bins  binaryCache
	polMu sync.Mutex // see policy.go
	mux   *http.ServeMux
	fail  failLimiter
	notif *notifier
	upd   *updater
	adv   *advisories
	vulns *vulnMatcher
}

func New(st *Store, opt Options) (*Server, error) {
	if opt.CheckinInterval <= 0 {
		opt.CheckinInterval = 30 * time.Second
	}
	if opt.MetricRetention <= 0 {
		opt.MetricRetention = 7 * 24 * time.Hour
	}
	s := &Server{st: st, opt: opt, hub: newHub(), live: newLiveHub(), mux: http.NewServeMux(), fail: failLimiter{m: map[string][]time.Time{}}}
	s.notif = newNotifier(st, opt.PublicURL, s.onlineWindow())
	var err error
	if s.upd, err = newUpdater(opt); err != nil {
		return nil, err
	}
	if s.adv, err = newAdvisories(opt); err != nil {
		return nil, err
	}
	s.vulns = newVulnMatcher(st, s.adv)
	if err := s.openAdvisories(); err != nil {
		return nil, err
	}
	if err := s.bootstrap(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) bootstrap() error {
	if tok, err := s.st.Setting("enroll_token"); err != nil {
		return err
	} else if tok == "" {
		if err := s.st.SetSetting("enroll_token", randToken(16)); err != nil {
			return err
		}
	}
	hash, err := s.st.Setting("admin_password_hash")
	if err != nil {
		return err
	}
	pw := s.opt.AdminPassword
	if pw == "" && hash == "" {
		pw = randToken(8)
		log.Printf("================================================================")
		log.Printf(" Generated admin credentials:  admin / %s", pw)
		log.Printf(" Change them with --admin-password or RANIUM_ADMIN_PASSWORD.")
		log.Printf("================================================================")
	}
	// Setting the same password again, as at every start with
	// RANIUM_ADMIN_PASSWORD, must not end the sessions.
	if pw != "" && bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) != nil {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		return s.st.SetPassword(string(h), "")
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	s.mux.ServeHTTP(w, r)
}

// RunHousekeeping expires stale jobs, prunes history and drives rollouts and
// schedules until ctx ends.
func (s *Server) RunHousekeeping(ctx context.Context) {
	go s.runRollouts(ctx)
	go s.notif.run(ctx)
	go s.runSchedules(ctx)
	go s.upd.run(ctx)
	go s.maintainSeen(ctx)
	go s.adv.run(ctx, s.vulns.wanted)
	go s.vulns.run(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := s.st.Housekeep(s.opt.MetricRetention); err != nil {
			log.Printf("housekeeping: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) routes() {
	m := s.mux
	// Agent API (bearer token auth).
	m.HandleFunc("POST /api/agent/enroll", s.agentEnroll)
	m.HandleFunc("POST /api/agent/checkin", s.agentAuth(s.agentCheckin))
	m.HandleFunc("POST /api/agent/inventory", s.agentAuth(s.agentInventory))
	m.HandleFunc("POST /api/agent/software", s.agentAuth(s.agentSoftware))
	m.HandleFunc("POST /api/agent/hardening", s.agentAuth(s.agentHardening))
	m.HandleFunc("GET /api/agent/poll", s.agentAuth(s.agentPoll))
	m.HandleFunc("POST /api/agent/jobs/{id}/progress", s.agentAuth(s.agentJobProgress))
	m.HandleFunc("POST /api/agent/jobs/{id}/result", s.agentAuth(s.agentJobResult))
	m.HandleFunc("GET /api/agent/relay/poll", s.agentAuth(s.relayPoll))
	m.HandleFunc("POST /api/agent/relay/enroll", s.agentAuth(s.relayEnroll))
	m.HandleFunc("POST /api/agent/relay/status", s.agentAuth(s.relayStatus))
	m.HandleFunc("POST /api/agent/processes", s.agentAuth(s.agentProcesses))

	// Agent distribution (public: binaries and scripts contain no secrets).
	m.HandleFunc("GET /install.sh", s.installSh)
	m.HandleFunc("GET /install.ps1", s.installPs1)
	m.HandleFunc("GET /download/{file}", s.download)

	// Console API (session cookie auth).
	m.HandleFunc("POST /api/login", s.login)
	m.HandleFunc("POST /api/logout", s.logout)
	m.HandleFunc("GET /api/me", s.ui(s.me))
	m.HandleFunc("GET /api/summary", s.ui(s.summary))
	m.HandleFunc("GET /api/fleet/metrics", s.ui(s.fleetMetrics))
	m.HandleFunc("GET /api/endpoints", s.ui(s.listEndpoints))
	m.HandleFunc("PATCH /api/endpoints", s.ui(s.patchEndpoints))
	m.HandleFunc("GET /api/endpoints/{id}", s.ui(s.getEndpoint))
	m.HandleFunc("PATCH /api/endpoints/{id}", s.ui(s.patchEndpoint))
	m.HandleFunc("DELETE /api/endpoints/{id}", s.ui(s.deleteEndpoint))
	m.HandleFunc("GET /api/endpoints/{id}/metrics", s.ui(s.endpointMetrics))
	m.HandleFunc("GET /api/endpoints/{id}/interface-metrics", s.ui(s.interfaceMetrics))
	m.HandleFunc("GET /api/connections", s.ui(s.listConnections))
	m.HandleFunc("POST /api/connections", s.ui(s.saveConnection))
	m.HandleFunc("PUT /api/connections/{id}", s.ui(s.saveConnection))
	m.HandleFunc("DELETE /api/connections/{id}", s.ui(s.removeConnection))
	m.HandleFunc("GET /api/endpoints/{id}/jobs", s.ui(s.endpointJobs))
	m.HandleFunc("GET /api/endpoints/{id}/processes", s.ui(s.getProcesses))
	m.HandleFunc("POST /api/endpoints/{id}/processes", s.ui(s.startProcesses))
	m.HandleFunc("DELETE /api/endpoints/{id}/processes", s.ui(s.stopProcesses))
	m.HandleFunc("GET /api/endpoints/{id}/software", s.ui(s.endpointSoftware))
	m.HandleFunc("GET /api/software", s.ui(s.listSoftware))
	m.HandleFunc("GET /api/endpoints/{id}/vulnerabilities", s.ui(s.endpointVulns))
	m.HandleFunc("GET /api/vulnerabilities", s.ui(s.listVulns))
	m.HandleFunc("GET /api/vulnerabilities/{cve}", s.ui(s.vulnDetail))
	m.HandleFunc("GET /api/settings/advisories", s.ui(s.getAdvisories))
	m.HandleFunc("PUT /api/settings/advisories", s.ui(s.putAdvisories))
	m.HandleFunc("POST /api/settings/advisories/refresh", s.ui(s.refreshAdvisories))
	m.HandleFunc("GET /api/software/detail", s.ui(s.softwareDetail))
	m.HandleFunc("GET /api/endpoints/{id}/hardening", s.ui(s.endpointHardening))
	m.HandleFunc("GET /api/hardening", s.ui(s.listHardening))
	m.HandleFunc("GET /api/hardening/{check}", s.ui(s.hardeningDetail))
	m.HandleFunc("POST /api/hardening/{check}/accept", s.ui(s.acceptFinding))
	m.HandleFunc("POST /api/hardening/{check}/unaccept", s.ui(s.unacceptFinding))
	m.HandleFunc("GET /api/patches", s.ui(s.patches))
	m.HandleFunc("GET /api/patch-rules", s.ui(s.listRules))
	m.HandleFunc("POST /api/patch-rules", s.ui(s.saveRule))
	m.HandleFunc("PUT /api/patch-rules/{id}", s.ui(s.saveRule))
	m.HandleFunc("DELETE /api/patch-rules/{id}", s.ui(s.deleteRule))
	m.HandleFunc("POST /api/patch-approvals", s.ui(s.approveUpdate))
	m.HandleFunc("POST /api/patch-approvals/revoke", s.ui(s.revokeApproval))
	m.HandleFunc("POST /api/patches/preview", s.ui(s.previewPatch))
	m.HandleFunc("GET /api/sensors", s.ui(s.sensors))
	m.HandleFunc("GET /api/actions", s.ui(s.listActions))
	m.HandleFunc("POST /api/actions", s.ui(s.createAction))
	m.HandleFunc("GET /api/actions/{id}", s.ui(s.getAction))
	m.HandleFunc("POST /api/actions/{id}/cancel", s.ui(s.cancelAction))
	m.HandleFunc("GET /api/actions/{id}/answers", s.ui(s.actionAnswers))
	m.HandleFunc("GET /api/schedules", s.ui(s.listSchedules))
	m.HandleFunc("POST /api/schedules", s.ui(s.saveSchedule))
	m.HandleFunc("PUT /api/schedules/{id}", s.ui(s.saveSchedule))
	m.HandleFunc("DELETE /api/schedules/{id}", s.ui(s.deleteSchedule))
	m.HandleFunc("POST /api/schedules/{id}/run", s.ui(s.runScheduleNow))
	m.HandleFunc("GET /api/jobs/{id}", s.ui(s.getJob))
	m.HandleFunc("GET /api/server/update", s.ui(s.getUpdate))
	m.HandleFunc("POST /api/server/update", s.ui(s.startUpdate))
	m.HandleFunc("POST /api/server/update/check", s.ui(s.checkUpdate))
	m.HandleFunc("GET /api/settings", s.ui(s.getSettings))
	m.HandleFunc("POST /api/settings/rotate-enroll-token", s.ui(s.rotateEnrollToken))
	m.HandleFunc("POST /api/settings/password", s.ui(s.changePassword))
	m.HandleFunc("PUT /api/settings/notifications", s.ui(s.putNotifications))
	m.HandleFunc("DELETE /api/settings/notifications", s.ui(s.deleteNotifications))
	m.HandleFunc("POST /api/settings/notifications/test", s.ui(s.testNotification))
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { httpError(w, http.StatusNotFound, "not found") })

	// Static console.
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
}

// --- auth -------------------------------------------------------------------

type ctxKey int

const userKey ctxKey = 0

const sessionCookie = "ranium_session"

// ui wraps console handlers: requires a session, and for state-changing
// requests a custom header that browsers will not send cross-site (CSRF).
func (s *Server) ui(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			httpError(w, http.StatusUnauthorized, "login required")
			return
		}
		user, ok := s.st.SessionUser(c.Value)
		if !ok {
			httpError(w, http.StatusUnauthorized, "session expired")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Ranium") != "1" {
			httpError(w, http.StatusForbidden, "missing X-Ranium header")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
	}
}

func userOf(r *http.Request) string { u, _ := r.Context().Value(userKey).(string); return u }

// failLimiter slows down password guessing per client address.
type failLimiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func (f *failLimiter) blocked(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range f.m[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(f.m, ip)
	} else {
		f.m[ip] = keep
	}
	return len(keep) >= 10
}

func (f *failLimiter) add(ip string) {
	f.mu.Lock()
	f.m[ip] = append(f.m[ip], time.Now())
	f.mu.Unlock()
}

// ParseProxies reads a comma-separated list of addresses and CIDR ranges.
func ParseProxies(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(list, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil {
				return nil, fmt.Errorf("trusted proxy %q: want an IP address or CIDR range", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

func (s *Server) trustedProxy(a netip.Addr) bool {
	for _, p := range s.opt.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP is the address of the client, seen through trusted proxies. Each
// proxy appends the address it was contacted from to X-Forwarded-For, so the
// last one that isn't a trusted proxy counts; anything before it could be made
// up by the client.
func (s *Server) clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := ap.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.trustedProxy(ip); i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = a.Unmap()
	}
	return ip.String()
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if !readJSON(w, r, &req) {
		return
	}
	ip := s.clientIP(r)
	if s.fail.blocked(ip) {
		if r.Header.Get("X-Forwarded-For") != "" && len(s.opt.TrustedProxies) == 0 {
			log.Printf("logins from %s are blocked after too many failures; if that is your reverse proxy, set --trusted-proxies", ip)
		}
		httpError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}
	hash, _ := s.st.Setting("admin_password_hash")
	if req.Username != "admin" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		s.fail.add(ip)
		time.Sleep(400 * time.Millisecond)
		httpError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	tok, err := s.st.CreateSession(req.Username, 7*24*time.Hour)
	if err != nil {
		serverError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: s.opt.SecureCookies || r.TLS != nil, MaxAge: 7 * 24 * 3600,
	})
	writeJSON(w, map[string]string{"username": req.Username})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.st.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"username": userOf(r)})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	hash, _ := s.st.Setting("admin_password_hash")
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Current)) != nil {
		httpError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	if len(req.New) < 8 {
		httpError(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	h, err := bcrypt.GenerateFromPassword([]byte(req.New), bcrypt.DefaultCost)
	if err != nil {
		serverError(w, err)
		return
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		serverError(w, err)
		return
	}
	if err := s.st.SetPassword(string(h), c.Value); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// --- helpers ----------------------------------------------------------------

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("error: %v", err)
	httpError(w, http.StatusInternalServerError, "internal error")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		httpError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}
