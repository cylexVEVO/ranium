package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ranium/internal/proto"
)

// hub wakes long-polling agents when new jobs are queued for them.
type hub struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

func newHub() *hub { return &hub{ch: map[string]chan struct{}{}} }

func (h *hub) channel(id string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.ch[id]
	if !ok {
		c = make(chan struct{}, 1)
		h.ch[id] = c
	}
	return c
}

func (h *hub) notify(id string) {
	select {
	case h.channel(id) <- struct{}{}:
	default:
	}
}

type epKey struct{}

func (s *Server) agentAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			httpError(w, http.StatusUnauthorized, "missing token")
			return
		}
		id, ok := s.st.AuthEndpoint(tok)
		if !ok {
			httpError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		// A relay speaks for the devices behind it, and only for those.
		if dev := r.Header.Get(proto.DeviceHeader); dev != "" {
			if s.st.relayOf(dev) != id {
				httpError(w, http.StatusGone, "no such device")
				return
			}
			id = dev
		}
		h(w, r.WithContext(context.WithValue(r.Context(), epKey{}, id)))
	}
}

func endpointOf(r *http.Request) string { id, _ := r.Context().Value(epKey{}).(string); return id }

func (s *Server) agentEnroll(w http.ResponseWriter, r *http.Request) {
	var req proto.EnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	want, _ := s.st.Setting("enroll_token")
	if want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(req.EnrollToken)) != 1 {
		time.Sleep(300 * time.Millisecond)
		httpError(w, http.StatusForbidden, "invalid enrollment token")
		return
	}
	if strings.HasPrefix(req.MachineID, deviceIDPrefix) || len(req.MachineID) < 8 || len(req.MachineID) > 128 {
		httpError(w, http.StatusBadRequest, "invalid machine id")
		return
	}
	id, token, err := s.st.Enroll(req.MachineID, req.Hostname)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, proto.EnrollResponse{EndpointID: id, Token: token})
}

func (s *Server) agentCheckin(w http.ResponseWriter, r *http.Request) {
	var req proto.CheckinRequest
	if !readJSON(w, r, &req) {
		return
	}
	if r.Header.Get(proto.DeviceHeader) != "" {
		cleanDevice(&req)
	} else {
		req.Info.Supports, req.Metrics.Lacks, req.Metrics.Interfaces = nil, nil, nil
	}
	if err := s.st.Checkin(endpointOf(r), req); err != nil {
		serverError(w, err)
		return
	}
	want, err := s.st.WantSoftware(endpointOf(r), req.Software)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, proto.CheckinResponse{CheckinInterval: int(s.opt.CheckinInterval.Seconds()), WantSoftware: want})
}

func (s *Server) agentInventory(w http.ResponseWriter, r *http.Request) {
	var rep proto.InventoryReport
	if !readJSON(w, r, &rep) {
		return
	}
	if err := s.st.SaveInventory(endpointOf(r), rep); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// agentPoll long-polls: it returns as soon as jobs are available, or after `wait` seconds.
func (s *Server) agentPoll(w http.ResponseWriter, r *http.Request) {
	id := endpointOf(r)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), 55)
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	wake := s.hub.channel(id)
	for {
		jobs, err := s.st.DispatchJobs(r.Context(), id)
		if err != nil {
			if r.Context().Err() == nil {
				serverError(w, err)
			}
			return
		}
		left := time.Until(deadline)
		live := s.live.wanted(id)
		relay := r.URL.Query().Get("relay") == "0" && s.st.hasConnections(id)
		if len(jobs) > 0 || live || relay || left <= 0 {
			if jobs == nil {
				jobs = []proto.Job{}
			}
			writeJSON(w, proto.PollResponse{Jobs: jobs, LiveProcesses: live, Relay: relay})
			return
		}
		// Re-check every 5s too, so scheduled actions start when they become due.
		t := time.NewTimer(min(left, 5*time.Second))
		select {
		case <-wake:
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
		t.Stop()
	}
}

func jobID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpError(w, http.StatusBadRequest, "bad id")
		return 0, false
	}
	return id, true
}

func (s *Server) agentJobProgress(w http.ResponseWriter, r *http.Request) {
	id, ok := jobID(w, r)
	if !ok {
		return
	}
	var p proto.JobProgress
	if !readJSON(w, r, &p) {
		return
	}
	if err := s.st.JobProgress(endpointOf(r), id, p.Output); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) agentJobResult(w http.ResponseWriter, r *http.Request) {
	id, ok := jobID(w, r)
	if !ok {
		return
	}
	var res proto.JobResult
	if !readJSON(w, r, &res) {
		return
	}
	if err := s.st.JobResult(endpointOf(r), id, res); err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
