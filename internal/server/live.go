package server

import (
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"time"

	"ranium/internal/proto"
)

// Live process view. A console viewer opens a session; while its lease is
// fresh the agent streams snapshots (see agent/live.go). The console renews
// the lease each time it fetches a snapshot, so closing the page, hiding the
// tab or pressing Stop ends the stream within liveLease.
const (
	liveLease    = 30 * time.Second
	liveInterval = 2 // seconds between agent snapshots
	liveResend   = 10 * time.Second
)

type liveHub struct {
	mu sync.Mutex
	m  map[string]*liveSession
}

type liveSession struct {
	until    time.Time // lease
	sentAt   time.Time // last time the agent was asked to start
	lastPost time.Time // last snapshot received
	snap     *proto.ProcessSnapshot
}

func newLiveHub() *liveHub { return &liveHub{m: map[string]*liveSession{}} }

func (h *liveHub) get(id string, now time.Time) *liveSession {
	ls := h.m[id]
	if ls != nil && now.After(ls.until) {
		delete(h.m, id)
		return nil
	}
	return ls
}

// wanted reports whether the agent should be told to start streaming. It
// marks the request as sent so a long poll doesn't return in a tight loop
// while the agent starts up.
func (h *liveHub) wanted(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	ls := h.get(id, now)
	if ls == nil || now.Sub(ls.lastPost) < 3*liveInterval*time.Second || now.Sub(ls.sentAt) < liveResend {
		return false
	}
	ls.sentAt = now
	return true
}

func (s *Server) agentProcesses(w http.ResponseWriter, r *http.Request) {
	var snap proto.ProcessSnapshot
	if !readJSON(w, r, &snap) {
		return
	}
	if len(snap.Procs) > proto.MaxLiveProcs {
		snap.Procs = snap.Procs[:proto.MaxLiveProcs]
	}
	id := endpointOf(r)
	h := s.live
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	ls := h.get(id, now)
	if ls == nil {
		writeJSON(w, proto.LiveAck{Continue: false})
		return
	}
	snap.Time = now.Unix() // trust the server clock for "updated n s ago"
	ls.snap, ls.lastPost = &snap, now
	writeJSON(w, proto.LiveAck{Continue: true, Interval: liveInterval})
}

type liveView struct {
	Active   bool                   `json:"active"`
	Snapshot *proto.ProcessSnapshot `json:"snapshot"`
}

// startProcesses opens (or renews) the live view of one endpoint.
func (s *Server) startProcesses(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	e, err := s.st.Endpoint(id, s.onlineAfter())
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "endpoint not found")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	if e.isDevice() {
		httpError(w, http.StatusBadRequest, "processes can't be listed on this kind of device")
		return
	}
	if !e.Online {
		httpError(w, http.StatusConflict, "endpoint is offline")
		return
	}
	h := s.live
	h.mu.Lock()
	now := time.Now()
	ls := h.get(id, now)
	if ls == nil {
		ls = &liveSession{}
		h.m[id] = ls
	}
	ls.until = now.Add(liveLease)
	v := liveView{Active: true, Snapshot: ls.snap}
	h.mu.Unlock()
	s.hub.notify(id) // wake the agent's long poll
	writeJSON(w, v)
}

// getProcesses returns the latest snapshot and renews an active lease.
func (s *Server) getProcesses(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h := s.live
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	ls := h.get(id, now)
	if ls == nil {
		writeJSON(w, liveView{})
		return
	}
	ls.until = now.Add(liveLease)
	writeJSON(w, liveView{Active: true, Snapshot: ls.snap})
}

func (s *Server) stopProcesses(w http.ResponseWriter, r *http.Request) {
	h := s.live
	h.mu.Lock()
	delete(h.m, r.PathValue("id"))
	h.mu.Unlock()
	writeJSON(w, liveView{})
}
