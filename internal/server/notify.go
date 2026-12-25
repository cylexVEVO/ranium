package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ranium/internal/proto"
)

// Push notifications through brrr (https://brrr.now/docs). A monitor loop
// compares the fleet with the state it last saw, stored in the database, and
// queues a message for each change. State is tracked even while notifications
// are off, so turning them on reports only what happens from then on.
const (
	brrrAPI = "https://api.brrr.now/v1/"

	notifyTick       = 15 * time.Second
	notifyGap        = time.Minute // longer than this between ticks: the server was down or asleep
	notifySettingKey = "notifications"

	diskAlertPercent = 90 // same level the console colors as critical
	diskClearPercent = 85 // re-arm only below this, so a disk hovering at 90% alerts once

	// CPU and memory are judged by their average over a while: short spikes
	// are normal.
	loadWindow       = 10 * time.Minute
	loadAlertPercent = 90
	loadClearPercent = 80

	defaultOfflineMinutes = 5
	maxOfflineMinutes     = 24 * 60
)

const (
	eventOffline      = "endpoint_offline"
	eventActionFailed = "action_failed"
	eventActionDone   = "action_done"
	eventSecurity     = "security_updates"
	eventDisk         = "disk_full"
	eventCPU          = "cpu_high"
	eventMemory       = "memory_high"
)

type notifyEvent struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"` // in the catalogue: the default
}

var notifyEvents = []notifyEvent{
	{eventOffline, "Endpoint offline", "An endpoint stops checking in, and when it comes back", true},
	{eventActionFailed, "Action failed", "A deployment, reboot, scan or agent update fails or expires on an endpoint, or a rollout halts", true},
	{eventActionDone, "Action finished", "Every endpoint in an action is done, whatever the outcome", false},
	{eventSecurity, "New security updates", "A scan finds more security updates than the one before", true},
	{eventDisk, "Disk almost full", fmt.Sprintf("A filesystem reaches %d%%", diskAlertPercent), true},
	{eventCPU, "High CPU usage", fmt.Sprintf("CPU averages %d%% or more over %d minutes", loadAlertPercent, int(loadWindow.Minutes())), true},
	{eventMemory, "High memory usage", fmt.Sprintf("Memory averages %d%% or more over %d minutes", loadAlertPercent, int(loadWindow.Minutes())), true},
}

type notifySettings struct {
	Secret         string          `json:"secret"`
	Events         map[string]bool `json:"events"`
	OfflineMinutes int             `json:"offline_minutes"`
}

func (c notifySettings) enabled(key string) bool {
	if on, ok := c.Events[key]; ok {
		return on
	}
	for _, e := range notifyEvents {
		if e.Key == key {
			return e.Enabled
		}
	}
	return false
}

func (s *Store) notifySettings() (notifySettings, error) {
	c := notifySettings{}
	v, err := s.Setting(notifySettingKey)
	if err != nil {
		return c, err
	}
	if v != "" {
		if err := json.Unmarshal([]byte(v), &c); err != nil {
			return c, fmt.Errorf("notification settings: %w", err)
		}
	}
	if c.OfflineMinutes <= 0 {
		c.OfflineMinutes = defaultOfflineMinutes
	}
	return c, nil
}

var brrrSecretRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,200}$`)

// parseBrrrSecret accepts a webhook URL as copied from the brrr app, or just
// its secret.
func parseBrrrSecret(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		rest, ok := strings.CutPrefix(v, brrrAPI)
		if !ok {
			return "", errors.New("the webhook must start with " + brrrAPI)
		}
		v, _, _ = strings.Cut(rest, "?")
		v = strings.TrimSuffix(v, "/")
	}
	if !brrrSecretRe.MatchString(v) {
		return "", errors.New("that doesn't look like a brrr webhook; copy it from the brrr app")
	}
	return v, nil
}

// brrrMessage is the JSON body of a brrr webhook call.
type brrrMessage struct {
	Title    string `json:"title,omitempty"`
	Message  string `json:"message"`
	ThreadID string `json:"thread_id,omitempty"`
	OpenURL  string `json:"open_url,omitempty"`

	// refresh, if set, brings the message up to date before each delivery
	// attempt. It returns false if there is nothing left to say.
	refresh func() (brrrMessage, bool, error)
}

type notifier struct {
	st          *Store
	api         string
	publicURL   string
	onlineAfter time.Duration
	client      *http.Client
	backoff     []time.Duration
	queue       chan brrrMessage

	lastCheck, quietUntil time.Time // used only by check

	mu        sync.Mutex
	lastSent  int64
	lastError string
}

func newNotifier(st *Store, publicURL string, onlineAfter time.Duration) *notifier {
	return &notifier{
		st: st, api: brrrAPI, publicURL: strings.TrimRight(publicURL, "/"), onlineAfter: onlineAfter,
		client: &http.Client{
			Timeout: 15 * time.Second,
			// The URL holds the secret: never carry it anywhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		backoff: []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute},
		queue:   make(chan brrrMessage, 100),
	}
}

func (n *notifier) run(ctx context.Context) {
	go n.deliver(ctx)
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for {
		if err := n.check(time.Now()); err != nil {
			log.Printf("notifications: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// --- delivery ---------------------------------------------------------------

// permanentError is a delivery failure that retrying won't fix.
type permanentError struct{ error }

// send makes one delivery attempt. Its errors never contain the secret.
func (n *notifier) send(ctx context.Context, secret string, m brrrMessage) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.api+secret, bytes.NewReader([]byte(mustJSON(m))))
	if err != nil {
		return permanentError{errors.New("invalid webhook")}
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := n.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // url.Error prints the URL
		}
		return fmt.Errorf("could not reach brrr: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode/100 == 2 {
		return nil
	}
	if res.StatusCode == http.StatusNotFound {
		return permanentError{errors.New("brrr does not recognize this webhook; it may have been rotated in the app")}
	}
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&body)
	err = fmt.Errorf("brrr answered %s", res.Status)
	if body.Error != "" {
		err = fmt.Errorf("%w: %s", err, clip(strings.ReplaceAll(body.Error, secret, "…"), 200))
	}
	if res.StatusCode/100 == 5 || res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusRequestTimeout {
		return err
	}
	return permanentError{err}
}

func (n *notifier) record(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err != nil {
		n.lastError = err.Error()
		return
	}
	n.lastError, n.lastSent = "", now()
}

func (n *notifier) status() (lastSent int64, lastError string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lastSent, n.lastError
}

func (n *notifier) deliver(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-n.queue:
			n.deliverOne(ctx, m)
		}
	}
}

func (n *notifier) deliverOne(ctx context.Context, m brrrMessage) {
	for attempt := 0; ; attempt++ {
		// Read the settings every time: the webhook may be replaced or removed
		// while a message waits for its retry.
		c, err := n.st.notifySettings()
		if err == nil {
			if c.Secret == "" {
				return
			}
			cur, ok := m, true
			if m.refresh != nil {
				cur, ok, err = m.refresh()
			}
			if err == nil {
				if !ok {
					return
				}
				err = n.send(ctx, c.Secret, cur)
			}
		}
		if ctx.Err() != nil {
			return
		}
		n.record(err)
		if err == nil {
			return
		}
		var perm permanentError
		if errors.As(err, &perm) || attempt >= len(n.backoff) {
			log.Printf("notification %q dropped: %v", m.Title, err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(n.backoff[attempt]):
		}
	}
}

// complete clips the message and links it to a page of the console.
func (n *notifier) complete(m brrrMessage, path string) brrrMessage {
	m.Title, m.Message = clip(m.Title, 120), clip(m.Message, 1000)
	if n.publicURL != "" {
		m.OpenURL = n.publicURL + "/#" + path
	}
	return m
}

func (n *notifier) push(m brrrMessage, path string) {
	m = n.complete(m, path)
	select {
	case n.queue <- m:
	default:
		log.Printf("notification %q dropped: too many waiting", m.Title)
	}
}

func clip(s string, limit int) string {
	if r := []rune(s); len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

// --- monitor ----------------------------------------------------------------

func (n *notifier) check(at time.Time) error {
	at = at.Round(0) // wall clock, so that time asleep counts as a gap
	c, err := n.st.notifySettings()
	if err != nil {
		return err
	}
	offlineAfter := max(time.Duration(c.OfflineMinutes)*time.Minute, n.onlineAfter)
	// After downtime every endpoint looks offline. Give them time to check in.
	if at.Sub(n.lastCheck) > notifyGap {
		n.quietUntil = at.Add(offlineAfter)
	}
	n.lastCheck = at
	return errors.Join(n.checkEndpoints(c, at, offlineAfter), n.checkActions(c, at))
}

// alertState is what an endpoint's last check saw.
type alertState struct {
	Offline  bool     `json:"offline,omitempty"`
	Silent   bool     `json:"silent,omitempty"` // don't report this outage or its end
	Disks    []string `json:"disks,omitempty"`  // mounts already reported as full
	Security int      `json:"security,omitempty"`
	Load     bool     `json:"load,omitempty"` // usage was judged before; the first time is the baseline
	CPU      bool     `json:"cpu,omitempty"`  // usage already reported as high
	Memory   bool     `json:"memory,omitempty"`
	// Devices only: when the relay was last not reporting. Nothing is known
	// about the device from before that.
	Blind int64 `json:"blind,omitempty"`
}

// notice is one endpoint's part of a message.
type notice struct{ id, host, text string }

func (n *notifier) checkEndpoints(c notifySettings, at time.Time, offlineAfter time.Duration) error {
	eps, err := n.st.Endpoints(at.Add(-n.onlineAfter).Unix(), false)
	if err != nil {
		return err
	}
	states, err := n.st.alertStates()
	if err != nil {
		return err
	}
	loads, err := n.st.averageLoads(at)
	if err != nil {
		return err
	}
	quiet := at.Before(n.quietUntil)
	byID, behind := map[string]*Endpoint{}, map[string]int{}
	for _, e := range eps {
		byID[e.ID] = e
		if e.RelayID != "" {
			behind[e.RelayID]++
		}
	}
	var offline, back, security, disks, cpu, memory []notice
	for _, e := range eps {
		raw := states[e.ID]
		known := raw != ""
		if !known && quiet {
			continue // can't tell yet whether it is offline
		}
		var old alertState
		if known {
			_ = json.Unmarshal([]byte(raw), &old)
		}
		host := orDefault(e.Hostname, e.ID)
		cur := alertState{Offline: old.Offline, Silent: old.Silent, Disks: old.Disks, Security: e.SecurityCount, Load: old.Load, CPU: old.CPU, Memory: old.Memory, Blind: old.Blind}
		relay := byID[e.RelayID]
		if relay != nil && !relay.Online {
			cur.Blind = at.Unix()
		}

		switch {
		case e.Online:
			cur.Offline = false
		case relay != nil:
			// A device is offline once its relay has gone without an answer from
			// it for long enough. When the relay itself is gone, only that is news.
			if !quiet && relay.LastSeen-max(e.LastSeen, cur.Blind) >= int64(offlineAfter.Seconds()) {
				cur.Offline = true
			}
		case !quiet && e.LastSeen <= at.Add(-offlineAfter).Unix():
			cur.Offline = true
		}
		// Changing the endpoint's setting while it is offline silences the
		// rest of the outage either way: turning alerts on must send neither
		// a late "offline" nor a "back online" for something never reported.
		changedOffline := e.notifyOfflineChanged > e.LastSeen+int64(n.onlineAfter.Seconds())
		cur.Silent = !e.Online && (old.Silent || !e.NotifyOffline || changedOffline)
		if e.Online {
			cur.Disks = nil
			for _, d := range e.Metrics.Disks {
				was := slices.Contains(old.Disks, d.Mount)
				if d.Percent >= diskAlertPercent || was && d.Percent >= diskClearPercent {
					cur.Disks = append(cur.Disks, d.Mount)
					if !was && known {
						disks = append(disks, notice{e.ID, host, fmt.Sprintf("%s: %s is %.0f%% full", host, d.Mount, d.Percent)})
					}
				}
			}
		}
		// Judge usage only when the samples span the window without big gaps.
		if l, ok := loads[e.ID]; ok && e.Online &&
			l.first <= at.Add(n.onlineAfter-loadWindow).Unix() && l.samples >= int(loadWindow/n.onlineAfter) {
			high := func(was bool, avg float64) bool {
				return avg >= loadAlertPercent || was && avg >= loadClearPercent
			}
			cur.Load = true
			cur.CPU, cur.Memory = high(old.CPU, l.cpu), high(old.Memory, l.mem)
			if old.Load && cur.CPU && !old.CPU {
				cpu = append(cpu, notice{e.ID, host, fmt.Sprintf("%s: %.0f%% CPU over %d minutes", host, l.cpu, int(loadWindow.Minutes()))})
			}
			if old.Load && cur.Memory && !old.Memory {
				memory = append(memory, notice{e.ID, host, fmt.Sprintf("%s: %.0f%% memory over %d minutes", host, l.mem, int(loadWindow.Minutes()))})
			}
		}
		if known {
			if cur.Offline && !old.Offline && !cur.Silent {
				text := host
				if d := behind[e.ID]; d > 0 {
					text += fmt.Sprintf(" (and the monitoring of %d device(s) through it)", d)
				}
				offline = append(offline, notice{e.ID, host, text})
			}
			if old.Offline && !cur.Offline && !old.Silent && e.NotifyOffline {
				back = append(back, notice{e.ID, host, host})
			}
			if cur.Security > old.Security {
				security = append(security, notice{e.ID, host, fmt.Sprintf("%s: %d waiting (%d new)", host, cur.Security, cur.Security-old.Security)})
			}
		}
		if next := mustJSON(cur); next != raw {
			if err := n.st.setAlertState(e.ID, next); err != nil {
				return err
			}
		}
	}
	if c.Secret == "" {
		return nil
	}
	// One message per kind of change, so an outage doesn't send one per endpoint.
	send := func(event, one, many, sep string, ns []notice) {
		if len(ns) == 0 || !c.enabled(event) {
			return
		}
		compose := func(ns []notice) (brrrMessage, string) {
			title, path := one, "/endpoints/"+ns[0].id
			if len(ns) > 1 {
				title, path = fmt.Sprintf(many, len(ns)), "/endpoints"
			}
			texts := make([]string, len(ns))
			for i, x := range ns {
				texts[i] = x.text
			}
			return brrrMessage{Title: title, Message: listSome(texts, sep), ThreadID: "ranium-" + event}, path
		}
		m, path := compose(ns)
		if event == eventOffline {
			// Offline alerts may be turned off for some of these endpoints
			// while the message waits. If they are on again by now, the
			// news is still old.
			m.refresh = func() (brrrMessage, bool, error) {
				changed, err := n.st.notifyOfflineChangedSince(at)
				if err != nil {
					return brrrMessage{}, false, err
				}
				left := slices.DeleteFunc(slices.Clone(ns), func(x notice) bool { return changed[x.id] })
				if len(left) == 0 {
					return brrrMessage{}, false, nil
				}
				return n.complete(compose(left)), true, nil
			}
		}
		n.push(m, path)
	}
	send(eventOffline, "Endpoint offline", "%d endpoints offline", ", ", offline)
	send(eventOffline, "Endpoint back online", "%d endpoints back online", ", ", back)
	send(eventSecurity, "New security updates", "New security updates on %d endpoints", "\n", security)
	send(eventDisk, "Disk almost full", "%d disks almost full", "\n", disks)
	send(eventCPU, "High CPU usage", "High CPU usage on %d endpoints", "\n", cpu)
	send(eventMemory, "High memory usage", "High memory usage on %d endpoints", "\n", memory)
	return nil
}

// listSome joins the first few items and counts the rest.
func listSome(items []string, sep string) string {
	const limit = 6
	if len(items) > limit {
		items = append(slices.Clone(items[:limit]), fmt.Sprintf("+%d more", len(items)-limit))
	}
	return strings.Join(items, sep)
}

func (n *notifier) checkActions(c notifySettings, at time.Time) error {
	acts, err := n.st.unnotifiedActions(at.Unix())
	if err != nil {
		return err
	}
	for _, a := range acts {
		bad := a.failed + a.expired
		finished := a.active == 0
		var title, text string
		switch {
		case finished:
			// Failures were possibly reported while the action was running;
			// repeat them only if there are more, or the rollout halted.
			news := bad > a.reported || a.note != ""
			allCancelled := a.cancelled == a.total // also true if its endpoints were deleted
			if !allCancelled && (c.enabled(eventActionDone) || news && c.enabled(eventActionFailed)) {
				title = "Action finished"
				if bad > 0 {
					title = "Action finished with failures"
				}
				var parts []string
				for _, p := range []struct {
					n    int
					what string
				}{{a.succeeded, "succeeded"}, {a.failed, "failed"}, {a.expired, "expired"}, {a.cancelled, "cancelled"}} {
					if p.n > 0 {
						parts = append(parts, fmt.Sprintf("%d %s", p.n, p.what))
					}
				}
				text = clip(a.name, 200) + ": " + strings.Join(parts, ", ") + "."
			}
		case a.failed > 0 && a.reported == 0:
			// Don't make a failure wait for the slowest endpoint.
			if c.enabled(eventActionFailed) {
				title = "Action failing"
				text = fmt.Sprintf("%s: %d failed, %d still to finish.", clip(a.name, 200), a.failed, a.active)
			}
		default:
			continue
		}
		if c.Secret != "" && title != "" {
			if bad > 0 {
				hosts, err := n.st.failedHosts(a.id)
				if err != nil {
					return err
				}
				text += "\nFailed on: " + listSome(hosts, ", ")
			}
			if a.note != "" {
				text += "\n" + a.note
			}
		}
		if err := n.st.setActionNotified(a.id, finished, bad); err != nil {
			return err
		}
		if c.Secret != "" && title != "" {
			n.push(brrrMessage{Title: title, Message: text, ThreadID: fmt.Sprintf("ranium-action-%d", a.id)}, fmt.Sprintf("/actions/%d", a.id))
		}
	}
	return nil
}

// --- monitor state ----------------------------------------------------------

func (s *Store) alertStates() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT id, alerts FROM endpoints`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, st string
		if err := rows.Scan(&id, &st); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}

// notifyOfflineChangedSince returns the endpoints whose offline notifications
// were turned on or off since t.
func (s *Store) notifyOfflineChangedSince(t time.Time) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT id FROM endpoints WHERE notify_offline_changed>=?`, t.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// offlineMuted counts the endpoints whose offline notifications are off.
func (s *Store) offlineMuted() (n int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FROM endpoints WHERE notify_offline=0`).Scan(&n)
	return n, err
}

type averageLoad struct {
	cpu, mem float64
	first    int64 // oldest sample in the window
	samples  int
}

// averageLoads returns each endpoint's usage over the loadWindow before at.
func (s *Store) averageLoads(at time.Time) (map[string]averageLoad, error) {
	rows, err := s.db.Query(`SELECT endpoint_id, coalesce(avg(nullif(cpu,-1)),0), coalesce(avg(nullif(mem,-1)),0), min(ts), count(*) FROM metrics WHERE ts>=? AND ts<=? GROUP BY endpoint_id`,
		at.Add(-loadWindow).Unix(), at.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]averageLoad{}
	for rows.Next() {
		var id string
		var l averageLoad
		if err := rows.Scan(&id, &l.cpu, &l.mem, &l.first, &l.samples); err != nil {
			return nil, err
		}
		out[id] = l
	}
	return out, rows.Err()
}

func (s *Store) setAlertState(id, state string) error {
	_, err := s.db.Exec(`UPDATE endpoints SET alerts=? WHERE id=?`, state, id)
	return err
}

type actionProgress struct {
	id                                    int64
	name, note                            string
	reported                              int // failures already reported
	total, active                         int
	succeeded, failed, expired, cancelled int
}

// unnotifiedActions returns the progress of actions not yet seen finishing. A
// rollout's successful job stays active until the new agent build, or the
// patched endpoint's health, is verified.
func (s *Store) unnotifiedActions(t int64) ([]actionProgress, error) {
	rows, err := s.db.Query(`SELECT a.id, a.name, a.note, a.notified_failures, count(j.id),
	    count(CASE WHEN j.status IN ('pending','queued','running')
	      OR (j.status='succeeded' AND j.result='' AND a.kind=? AND a.expires_at>? AND json_extract(a.params,'$.rollout') IS NOT NULL)
	      OR (j.status='succeeded' AND j.health<>'' AND j.settled_at=0) THEN 1 END),
	    count(CASE WHEN j.status='succeeded' THEN 1 END), count(CASE WHEN j.status='failed' THEN 1 END),
	    count(CASE WHEN j.status='expired' THEN 1 END), count(CASE WHEN j.status='cancelled' THEN 1 END)
	  FROM actions a LEFT JOIN jobs j ON j.action_id=a.id
	  WHERE a.notified=0 AND a.kind<>'sensor' GROUP BY a.id ORDER BY a.id`, proto.JobUpdateAgent, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []actionProgress
	for rows.Next() {
		var a actionProgress
		if err := rows.Scan(&a.id, &a.name, &a.note, &a.reported, &a.total, &a.active, &a.succeeded, &a.failed, &a.expired, &a.cancelled); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) setActionNotified(id int64, finished bool, failures int) error {
	_, err := s.db.Exec(`UPDATE actions SET notified=?, notified_failures=? WHERE id=?`, finished, failures, id)
	return err
}

func (s *Store) failedHosts(actionID int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT coalesce(nullif(e.hostname,''), j.endpoint_id) FROM jobs j LEFT JOIN endpoints e ON e.id=j.endpoint_id
	  WHERE j.action_id=? AND j.status IN ('failed','expired') ORDER BY j.status DESC, 1 COLLATE NOCASE`, actionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// --- console API ------------------------------------------------------------

// notifyView describes the settings without revealing the webhook secret.
func (s *Server) notifyView() (map[string]any, error) {
	c, err := s.st.notifySettings()
	if err != nil {
		return nil, err
	}
	muted, err := s.st.offlineMuted()
	if err != nil {
		return nil, err
	}
	hint := ""
	if c.Secret != "" {
		hint = c.Secret[len(c.Secret)-4:]
	}
	events := slices.Clone(notifyEvents)
	for i := range events {
		events[i].Enabled = c.enabled(events[i].Key)
	}
	sent, lastErr := s.notif.status()
	return map[string]any{
		"configured": c.Secret != "", "webhook_hint": hint, "events": events, "offline_minutes": c.OfflineMinutes, "offline_muted": muted,
		"last_sent": sent, "last_error": lastErr, "links": s.opt.PublicURL != "",
	}, nil
}

func (s *Server) writeNotifyView(w http.ResponseWriter) {
	v, err := s.notifyView()
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, v)
}

func (s *Server) putNotifications(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Webhook        string          `json:"webhook"` // empty keeps the current one
		Events         map[string]bool `json:"events"`
		OfflineMinutes int             `json:"offline_minutes"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	c, err := s.st.notifySettings()
	if err != nil {
		serverError(w, err)
		return
	}
	if strings.TrimSpace(req.Webhook) != "" {
		if c.Secret, err = parseBrrrSecret(req.Webhook); err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if c.Secret == "" {
		httpError(w, http.StatusBadRequest, "paste your brrr webhook first")
		return
	}
	if req.OfflineMinutes < 1 || req.OfflineMinutes > maxOfflineMinutes {
		httpError(w, http.StatusBadRequest, fmt.Sprintf("offline minutes must be between 1 and %d", maxOfflineMinutes))
		return
	}
	c.OfflineMinutes = req.OfflineMinutes
	events := map[string]bool{}
	for _, e := range notifyEvents {
		on, ok := req.Events[e.Key]
		if !ok {
			on = c.enabled(e.Key)
		}
		events[e.Key] = on
	}
	c.Events = events
	if err := s.st.SetSetting(notifySettingKey, mustJSON(c)); err != nil {
		serverError(w, err)
		return
	}
	if req.Webhook != "" {
		s.notif.clearError() // it was about the previous webhook
	}
	s.writeNotifyView(w)
}

func (n *notifier) clearError() {
	n.mu.Lock()
	n.lastError = ""
	n.mu.Unlock()
}

// deleteNotifications forgets the webhook and keeps the other choices.
func (s *Server) deleteNotifications(w http.ResponseWriter, r *http.Request) {
	c, err := s.st.notifySettings()
	if err == nil {
		c.Secret = ""
		err = s.st.SetSetting(notifySettingKey, mustJSON(c))
	}
	if err != nil {
		serverError(w, err)
		return
	}
	s.notif.clearError()
	s.writeNotifyView(w)
}

func (s *Server) testNotification(w http.ResponseWriter, r *http.Request) {
	c, err := s.st.notifySettings()
	if err != nil {
		serverError(w, err)
		return
	}
	if c.Secret == "" {
		httpError(w, http.StatusBadRequest, "paste your brrr webhook first")
		return
	}
	m := brrrMessage{Title: "Ranium", Message: "Test notification: this server can reach you.", ThreadID: "ranium-test"}
	if s.opt.PublicURL != "" {
		m.OpenURL = s.notif.publicURL + "/#/settings"
	}
	err = s.notif.send(r.Context(), c.Secret, m)
	s.notif.record(err)
	if err != nil {
		httpError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
