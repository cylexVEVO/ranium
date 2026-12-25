package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ranium/internal/proto"
)

// Connections to devices that can't run an agent. An agent acting as the relay
// polls them and reports each device as an endpoint, which is tied to its
// connection by endpoints.connection_id. See internal/proto/device.go.

const connectionsSchema = `
CREATE TABLE IF NOT EXISTS connections (
  id TEXT PRIMARY KEY,
  relay_id TEXT NOT NULL,
  type TEXT NOT NULL,
  name TEXT NOT NULL,
  address TEXT NOT NULL,
  options TEXT NOT NULL,
  secret TEXT NOT NULL,       -- sealed to the relay's key; the server can't read it
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  checked_at INTEGER NOT NULL DEFAULT 0, -- latest status from the relay
  error TEXT NOT NULL DEFAULT '',
  devices INTEGER NOT NULL DEFAULT 0,
  certificate TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS interface_metrics (
  endpoint_id TEXT NOT NULL, name TEXT NOT NULL, ts INTEGER NOT NULL, rx REAL NOT NULL, tx REAL NOT NULL,
  PRIMARY KEY (endpoint_id, name, ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS interface_metrics_ts ON interface_metrics(ts);
`

// deviceIDPrefix marks the machine IDs of devices. Agents can't enroll with one.
const deviceIDPrefix = "device:"

type connection struct {
	proto.Connection
	Name        string `json:"name"`
	RelayID     string `json:"relay_id"`
	Relay       string `json:"relay"` // hostname; empty if the relay was removed
	RelayOnline bool   `json:"relay_online"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   int64  `json:"created_at"`
	CheckedAt   int64  `json:"checked_at"`
	Error       string `json:"error"`
	Devices     int    `json:"devices"`
	Certificate string `json:"certificate"`
	// The endpoints that belong to it.
	Endpoints []connEndpoint `json:"endpoints"`
}

type connEndpoint struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Online   bool   `json:"online"`
}

// isDevice reports whether the endpoint is monitored through a relay.
func (e *Endpoint) isDevice() bool { return e.ConnectionID != "" }

// supports reports whether jobs of a kind work on the endpoint. Agents run all
// kinds; devices say which.
func (e *Endpoint) supports(kind string) bool {
	return !e.isDevice() || slices.Contains(e.Info.Supports, kind)
}

// --- storage ----------------------------------------------------------------

const connCols = `c.id, c.type, c.address, c.options, c.secret, c.name, c.relay_id, coalesce(r.hostname,''), coalesce(r.last_seen,0),
  c.created_by, c.created_at, c.checked_at, c.error, c.devices, c.certificate FROM connections c LEFT JOIN endpoints r ON r.id=c.relay_id`

func scanConnection(sc interface{ Scan(...any) error }, onlineAfter int64) (*connection, error) {
	c := &connection{Endpoints: []connEndpoint{}}
	var opt string
	var seen int64
	if err := sc.Scan(&c.ID, &c.Type, &c.Address, &opt, &c.Secret, &c.Name, &c.RelayID, &c.Relay, &seen,
		&c.CreatedBy, &c.CreatedAt, &c.CheckedAt, &c.Error, &c.Devices, &c.Certificate); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(opt), &c.Options)
	c.RelayOnline = seen >= onlineAfter
	return c, nil
}

func (s *Store) connections(onlineAfter int64) ([]*connection, error) {
	rows, err := s.db.Query(`SELECT ` + connCols + ` ORDER BY c.name COLLATE NOCASE, c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*connection{}
	for rows.Next() {
		c, err := scanConnection(rows, onlineAfter)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) connection(id string) (*connection, error) {
	return scanConnection(s.db.QueryRow(`SELECT `+connCols+` WHERE c.id=?`, id), 0)
}

func (s *Store) saveConnection(c *connection) error {
	// A change the relay sees starts the status over: it was about the previous
	// settings.
	const same = `CASE WHEN relay_id=excluded.relay_id AND options=excluded.options AND secret=excluded.secret THEN `
	_, err := s.db.Exec(`INSERT INTO connections(id,relay_id,type,name,address,options,secret,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)
	  ON CONFLICT(id) DO UPDATE SET relay_id=excluded.relay_id, name=excluded.name, address=excluded.address, options=excluded.options,
	    secret=excluded.secret, checked_at=`+same+`checked_at ELSE 0 END, error=`+same+`error ELSE '' END, certificate=`+same+`certificate ELSE '' END`,
		c.ID, c.RelayID, c.Type, c.Name, c.Address, mustJSON(c.Options), c.Secret, c.CreatedBy, c.CreatedAt)
	return err
}

// deleteConnection also deletes the endpoints it led to.
func (s *Store) deleteConnection(id string) error {
	// First, so that the relay can't enroll its devices again.
	if _, err := s.db.Exec(`DELETE FROM connections WHERE id=?`, id); err != nil {
		return err
	}
	rows, err := s.db.Query(`SELECT id FROM endpoints WHERE connection_id=?`, id)
	if err != nil {
		return err
	}
	ids, err := scanStrings(rows)
	if err != nil {
		return err
	}
	for _, ep := range ids {
		if err := s.DeleteEndpoint(ep); err != nil {
			return err
		}
	}
	return nil
}

func scanStrings(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// relayConnections returns what a relay has to poll, and its hash.
func (s *Store) relayConnections(relayID string) ([]proto.Connection, string, error) {
	rows, err := s.db.Query(`SELECT `+connCols+` WHERE c.relay_id=? ORDER BY c.id`, relayID)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	list := []proto.Connection{}
	for rows.Next() {
		c, err := scanConnection(rows, 0)
		if err != nil {
			return nil, "", err
		}
		list = append(list, c.Connection)
	}
	sum := sha256.Sum256([]byte(mustJSON(list)))
	return list, hex.EncodeToString(sum[:8]), rows.Err()
}

// relayOf returns the relay that an endpoint is monitored through, if any.
func (s *Store) relayOf(endpointID string) (relay string) {
	_ = s.db.QueryRow(`SELECT c.relay_id FROM endpoints e JOIN connections c ON c.id=e.connection_id WHERE e.id=?`, endpointID).Scan(&relay)
	return relay
}

func (s *Store) hasConnections(relayID string) (yes bool) {
	_ = s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM connections WHERE relay_id=?)`, relayID).Scan(&yes)
	return yes
}

// enrollDevice returns the endpoint of a relay's device, creating it if needed.
func (s *Store) enrollDevice(relayID string, req proto.DeviceEnrollRequest) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var one int
	if err := tx.QueryRow(`SELECT 1 FROM connections WHERE id=? AND relay_id=?`, req.ConnectionID, relayID).Scan(&one); err != nil {
		return "", err
	}
	machine, t := deviceIDPrefix+req.ConnectionID+":"+req.Key, now()
	// The empty token hash matches no token: only the relay speaks for a device.
	if _, err := tx.Exec(`INSERT INTO endpoints(id,machine_id,token_hash,hostname,first_seen,last_seen,connection_id) VALUES(?,?,'',?,?,?,?)
	  ON CONFLICT(machine_id) DO NOTHING`, randToken(8), machine, req.Hostname, t, t, req.ConnectionID); err != nil {
		return "", err
	}
	var id string
	if err := tx.QueryRow(`SELECT id FROM endpoints WHERE machine_id=?`, machine).Scan(&id); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

// deviceJobs claims the jobs of all devices behind a relay.
func (s *Server) deviceJobs(r *http.Request, relayID string) ([]proto.DeviceJob, error) {
	rows, err := s.st.db.QueryContext(r.Context(), `SELECT e.id, e.connection_id, e.machine_id FROM endpoints e JOIN connections c ON c.id=e.connection_id
	  WHERE c.relay_id=? AND EXISTS (SELECT 1 FROM jobs j WHERE j.endpoint_id=e.id AND j.status='queued')`, relayID)
	if err != nil {
		return nil, err
	}
	var devs []proto.DeviceJob
	for rows.Next() {
		var d proto.DeviceJob
		var machine string
		if err := rows.Scan(&d.EndpointID, &d.ConnectionID, &machine); err != nil {
			rows.Close()
			return nil, err
		}
		d.Key = strings.TrimPrefix(machine, deviceIDPrefix+d.ConnectionID+":")
		devs = append(devs, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []proto.DeviceJob
	for _, d := range devs {
		jobs, err := s.st.DispatchJobs(r.Context(), d.EndpointID)
		if err != nil {
			return out, err
		}
		for _, j := range jobs {
			d.Job = j
			out = append(out, d)
		}
	}
	return out, nil
}

func saveInterfaces(tx execer, endpointID string, t int64, ifs []proto.InterfaceStats) error {
	for _, f := range ifs {
		if f.Disabled {
			continue
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO interface_metrics(endpoint_id,name,ts,rx,tx) VALUES(?,?,?,?,?)`, endpointID, f.Name, t, f.RxBps, f.TxBps); err != nil {
			return err
		}
	}
	return nil
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

type interfacePoint struct {
	TS int64   `json:"ts"`
	Rx float64 `json:"rx"`
	Tx float64 `json:"tx"`
}

func (s *Store) interfaceHistory(endpointID, name string, since, bucket int64) ([]interfacePoint, error) {
	rows, err := s.db.Query(`SELECT (ts/?)*? AS b, avg(rx), avg(tx) FROM interface_metrics WHERE endpoint_id=? AND name=? AND ts>=? GROUP BY b ORDER BY b`,
		bucket, bucket, endpointID, name, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []interfacePoint{}
	for rows.Next() {
		var p interfacePoint
		if err := rows.Scan(&p.TS, &p.Rx, &p.Tx); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// cleanDevice bounds what a device can put into the database and the console.
func cleanDevice(req *proto.CheckinRequest) {
	i, m := &req.Info, &req.Metrics
	for _, f := range []*string{&i.Hostname, &i.Platform, &i.PlatformFamily, &i.PlatformVersion, &i.Model, &i.Serial, &i.CPUModel, &i.Arch} {
		*f = proto.CleanField(*f)
	}
	i.AgentVersion, i.AgentSHA256, i.Relay, i.RelayKey, i.Hardening = "", "", 0, "", 0
	req.Software = nil
	m.Interfaces = m.Interfaces[:min(len(m.Interfaces), proto.MaxInterfaces)]
	for n := range m.Interfaces {
		f := &m.Interfaces[n]
		f.Name, f.Type, f.Comment, f.MAC = proto.CleanField(f.Name), proto.CleanField(f.Type), proto.CleanField(f.Comment), proto.CleanField(f.MAC)
	}
}

// --- relay API --------------------------------------------------------------

func relayChannel(id string) string { return "relay:" + id }

// wake makes an endpoint's agent, or the relay it is monitored through, ask for
// jobs right away.
func (s *Server) wake(endpointID string) {
	if relay := s.st.relayOf(endpointID); relay != "" {
		s.hub.notify(relayChannel(relay))
		return
	}
	s.hub.notify(endpointID)
}

// wakeRelay tells a relay that its connections have changed.
func (s *Server) wakeRelay(id string) {
	s.hub.notify(relayChannel(id))
	s.hub.notify(id) // it may not be acting as a relay yet
}

// relayPoll long-polls for jobs of the relay's devices and for changes to its
// connections.
func (s *Server) relayPoll(w http.ResponseWriter, r *http.Request) {
	id, have := endpointOf(r), r.URL.Query().Get("have")
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	deadline := time.Now().Add(time.Duration(min(max(wait, 0), 55)) * time.Second)
	wake := s.hub.channel(relayChannel(id))
	for {
		list, hash, err := s.st.relayConnections(id)
		if err != nil {
			serverError(w, err)
			return
		}
		out := proto.RelayPoll{Hash: hash}
		if hash != have {
			// Jobs wait for the next poll, when the relay knows the connections.
			out.Connections = list
			writeJSON(w, out)
			return
		}
		if out.Jobs, err = s.deviceJobs(r, id); err != nil && len(out.Jobs) == 0 {
			if r.Context().Err() == nil {
				serverError(w, err)
			}
			return
		}
		left := time.Until(deadline)
		if len(out.Jobs) > 0 || left <= 0 {
			writeJSON(w, out)
			return
		}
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

func (s *Server) relayEnroll(w http.ResponseWriter, r *http.Request) {
	var req proto.DeviceEnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Key) > 128 {
		httpError(w, http.StatusBadRequest, "invalid key")
		return
	}
	req.Hostname = proto.CleanField(req.Hostname)
	id, err := s.st.enrollDevice(endpointOf(r), req)
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "this connection was removed")
		return
	} else if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, proto.DeviceEnrollResponse{EndpointID: id})
}

func (s *Server) relayStatus(w http.ResponseWriter, r *http.Request) {
	var st proto.ConnectionStatus
	if !readJSON(w, r, &st) {
		return
	}
	if _, err := s.st.db.Exec(`UPDATE connections SET checked_at=?, error=?, devices=?, certificate=? WHERE id=? AND relay_id=?`,
		now(), clip(st.Error, 1000), st.Devices, clip(st.Certificate, 100), st.ConnectionID, endpointOf(r)); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// --- console API ------------------------------------------------------------

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	list, err := s.st.connections(s.onlineAfter())
	if err != nil {
		serverError(w, err)
		return
	}
	eps, err := s.st.Endpoints(s.onlineAfter(), false)
	if err != nil {
		serverError(w, err)
		return
	}
	type relayRef struct {
		ID       string `json:"id"`
		Hostname string `json:"hostname"`
		Online   bool   `json:"online"`
	}
	relays := []relayRef{}
	byID := map[string]*connection{}
	for _, c := range list {
		c.Secret = ""
		byID[c.ID] = c
	}
	for _, e := range eps {
		if c := byID[e.ConnectionID]; c != nil {
			c.Endpoints = append(c.Endpoints, connEndpoint{e.ID, e.Hostname, e.Online})
		}
		if e.Info.Relay > 0 && e.Info.RelayKey != "" && !e.isDevice() {
			relays = append(relays, relayRef{e.ID, e.Hostname, e.Online})
		}
	}
	writeJSON(w, map[string]any{"connections": list, "relays": relays})
}

var connHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// parseAddress accepts a host name or IP address, optionally with a port, and
// also a URL as copied from a browser.
func parseAddress(v string) (string, error) {
	v = strings.TrimSpace(v)
	if rest, ok := strings.CutPrefix(v, "http://"); ok && rest != "" {
		return "", reqError("only encrypted connections are supported: use https and the port of the secure service")
	}
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "https://"), "/")
	bad := reqError("enter a host name or IP address, optionally with a port, such as 192.168.88.1 or router.lan:8443")
	host, port := v, ""
	if net.ParseIP(v) == nil {
		if h, p, err := net.SplitHostPort(v); err == nil {
			host, port = h, p
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return "", bad
			}
		}
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) == nil && (len(host) > 253 || !connHostRe.MatchString(host)) {
		return "", bad
	}
	if port != "" {
		return net.JoinHostPort(host, port), nil
	}
	return host, nil
}

type connectionReq struct {
	Type        string                  `json:"type"`
	Name        string                  `json:"name"`
	Address     string                  `json:"address"`
	RelayID     string                  `json:"relay_id"`
	Options     proto.ConnectionOptions `json:"options"`
	Credentials *proto.ConnectionSecret `json:"credentials"` // missing keeps the stored ones
}

func checkCredentials(typ string, c *proto.ConnectionSecret) error {
	in := *c
	switch typ {
	case proto.ConnRouterOS:
		if in.Username == "" || in.Password == "" {
			return reqError("enter the username and password")
		}
		*c = proto.ConnectionSecret{Username: in.Username, Password: in.Password}
	case proto.ConnUniFi:
		if in.APIKey = strings.TrimSpace(in.APIKey); in.APIKey == "" || strings.ContainsAny(in.APIKey, "\r\n") {
			return reqError("enter the API key")
		}
		*c = proto.ConnectionSecret{APIKey: in.APIKey}
	case proto.ConnSNMP:
		if in.Community != "" {
			*c = proto.ConnectionSecret{Community: in.Community}
			break
		}
		if in.Username == "" || in.Password == "" {
			return reqError("enter the community, or the username and password for SNMPv3")
		}
		if len(in.Password) < 8 || in.Privacy != "" && len(in.Privacy) < 8 {
			return reqError("SNMPv3 passwords have at least 8 characters")
		}
		*c = proto.ConnectionSecret{Username: in.Username, Password: in.Password, Privacy: in.Privacy}
	}
	return nil
}

// saveConnection creates a connection, or changes the one in the path.
func (s *Server) saveConnection(w http.ResponseWriter, r *http.Request) {
	var req connectionReq
	if !readJSON(w, r, &req) {
		return
	}
	c, oldRelay, err := s.buildConnection(req, r.PathValue("id"), userOf(r))
	if err == nil {
		err = s.st.saveConnection(c)
	}
	if errors.Is(err, sql.ErrNoRows) {
		httpError(w, http.StatusNotFound, "this connection no longer exists")
		return
	} else if err != nil {
		actionError(w, err)
		return
	}
	s.wakeRelay(c.RelayID)
	if oldRelay != "" && oldRelay != c.RelayID {
		s.wakeRelay(oldRelay)
	}
	c.Secret = ""
	writeJSON(w, c)
}

func (s *Server) buildConnection(req connectionReq, id, user string) (c *connection, oldRelay string, err error) {
	if id != "" {
		if c, err = s.st.connection(id); err != nil {
			return nil, "", err
		}
		oldRelay = c.RelayID
		req.Type = c.Type
	} else {
		c = &connection{CreatedBy: user, CreatedAt: now(), Endpoints: []connEndpoint{}}
		c.ID, c.Type = randToken(8), req.Type
	}
	if !slices.Contains([]string{proto.ConnRouterOS, proto.ConnUniFi, proto.ConnSNMP}, req.Type) {
		return nil, "", reqError("unknown type of device")
	}
	addr, err := parseAddress(req.Address)
	if err != nil {
		return nil, "", err
	}
	relay, err := s.st.Endpoint(req.RelayID, 0)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", reqError("choose the agent that connects to the device")
	} else if err != nil {
		return nil, "", err
	}
	if relay.isDevice() || relay.Info.Relay == 0 || relay.Info.RelayKey == "" {
		return nil, "", reqError("the agent on " + relay.Hostname + " is too old to monitor devices: update it first")
	}
	if req.Credentials == nil && (id == "" || addr != c.Address || req.RelayID != c.RelayID) {
		return nil, "", reqError("enter the credentials: they are encrypted for one agent and one address")
	}
	req.Options.TrafficInterface, req.Options.Site = strings.TrimSpace(req.Options.TrafficInterface), strings.TrimSpace(req.Options.Site)
	if len(req.Options.TrafficInterface) > 200 || len(req.Options.Site) > 200 || len(req.Name) > 200 {
		return nil, "", reqError("that name is too long")
	}
	switch req.Type { // keep only what applies
	case proto.ConnRouterOS:
		req.Options.Site = ""
	case proto.ConnUniFi:
		req.Options.TrafficInterface = ""
	case proto.ConnSNMP:
		req.Options.Site, req.Options.AllowChanges = "", false
	}
	c.Address, c.RelayID, c.Relay, c.Options = addr, req.RelayID, relay.Hostname, req.Options
	c.Name = orDefault(strings.TrimSpace(req.Name), addr)
	if req.Credentials != nil {
		if err := checkCredentials(c.Type, req.Credentials); err != nil {
			return nil, "", err
		}
		req.Credentials.Type, req.Credentials.Address = c.Type, c.Address
		if c.Secret, err = req.Credentials.Seal(relay.Info.RelayKey); err != nil {
			return nil, "", err
		}
	}
	return c, oldRelay, nil
}

func (s *Server) removeConnection(w http.ResponseWriter, r *http.Request) {
	c, err := s.st.connection(r.PathValue("id"))
	if err == nil {
		err = s.st.deleteConnection(c.ID)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError(w, err)
		return
	}
	if c != nil {
		s.wakeRelay(c.RelayID)
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) interfaceMetrics(w http.ResponseWriter, r *http.Request) {
	since, bucket := rangeParams(r)
	pts, err := s.st.interfaceHistory(r.PathValue("id"), r.URL.Query().Get("name"), since, bucket)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, map[string]any{"bucket": bucket, "points": pts})
}
