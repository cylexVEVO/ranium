package devices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"ranium/internal/proto"
)

// uniFi polls the devices of a UniFi Network controller through its official
// local API, which needs UniFi Network 9 or later.
type uniFi struct {
	api *apiClient
	opt proto.ConnectionOptions

	mu      sync.Mutex
	prefix  string                 // path of the API, once found
	devices map[string]uniFiDevice // by key, from the latest poll
}

// UniFi OS consoles serve the API under the first path, self-hosted
// controllers without UniFi OS under the second.
var uniFiPrefixes = []string{"/proxy/network/integration", "/integration"}

func newUniFi(c proto.Connection, s proto.ConnectionSecret, pin *Pin) *uniFi {
	u := &uniFi{opt: c.Options, devices: map[string]uniFiDevice{}}
	u.api = newAPIClient(c.Address, 443, pin, func(req *http.Request) { req.Header.Set("X-API-KEY", s.APIKey) })
	u.api.reason = func(status int, body []byte) string {
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return "the controller refused the API key"
		}
		var e struct{ Message string }
		if json.Unmarshal(body, &e) == nil && e.Message != "" {
			return e.Message
		}
		return fmt.Sprintf("the controller answered with status %d", status)
	}
	return u
}

func (u *uniFi) Close() { u.api.http.CloseIdleConnections() }

type uniFiSite struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type uniFiDevice struct {
	ID        string   `json:"id"`
	MAC       string   `json:"macAddress"`
	IP        string   `json:"ipAddress"`
	Name      string   `json:"name"`
	Model     string   `json:"model"`
	State     string   `json:"state"`
	Firmware  string   `json:"firmwareVersion"`
	Updatable bool     `json:"firmwareUpdatable"`
	Features  []string `json:"features"`

	site string
}

type uniFiStats struct {
	Uptime int64    `json:"uptimeSec"`
	CPU    *float64 `json:"cpuUtilizationPct"`
	Memory *float64 `json:"memoryUtilizationPct"`
	Load1  *float64 `json:"loadAverage1Min"`
	Load5  float64  `json:"loadAverage5Min"`
	Load15 float64  `json:"loadAverage15Min"`
	Uplink *struct {
		Rx float64 `json:"rxRateBps"`
		Tx float64 `json:"txRateBps"`
	} `json:"uplink"`
	Interfaces struct {
		Radios []struct {
			GHz     float64 `json:"frequencyGHz"`
			Retries float64 `json:"txRetriesPct"`
		} `json:"radios"`
	} `json:"interfaces"`
}

// uniFiList reads all pages of a list.
func uniFiList[T any](ctx context.Context, u *uniFi, path string) ([]T, error) {
	var all []T
	for {
		var page struct {
			Total int `json:"totalCount"`
			Data  []T `json:"data"`
		}
		if err := u.api.do(ctx, "GET", fmt.Sprintf("%s%s?limit=200&offset=%d", u.prefix, path, len(all)), nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if len(page.Data) == 0 || len(all) >= page.Total {
			return all, nil
		}
	}
}

func (u *uniFi) connect(ctx context.Context) error {
	if u.prefix != "" {
		return nil
	}
	for _, p := range uniFiPrefixes {
		var info struct {
			Version string `json:"applicationVersion"`
		}
		err := u.api.do(ctx, "GET", p+"/v1/info", nil, &info)
		var ae *apiError
		if errors.As(err, &ae) && (ae.status == http.StatusNotFound || ae.status >= 300 && ae.status < 400) {
			continue
		}
		if err != nil {
			return err
		}
		u.prefix = p
		return nil
	}
	return errors.New("there is no UniFi Network API at this address. It needs the address of the console or controller, not of the access point, and UniFi Network 9 or later")
}

func (u *uniFi) Poll(ctx context.Context) ([]Sample, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.connect(ctx); err != nil {
		return nil, err
	}
	sites, err := uniFiList[uniFiSite](ctx, u, "/v1/sites")
	if err != nil {
		return nil, err
	}
	var out []Sample
	devices, found := map[string]uniFiDevice{}, false
	for _, site := range sites {
		if u.opt.Site != "" && !strings.EqualFold(site.Name, u.opt.Site) {
			continue
		}
		found = true
		base := "/v1/sites/" + url.PathEscape(site.ID)
		list, err := uniFiList[uniFiDevice](ctx, u, base+"/devices")
		if err != nil {
			return nil, err
		}
		clients, err := uniFiList[struct {
			Uplink string `json:"uplinkDeviceId"`
		}](ctx, u, base+"/clients")
		if err != nil {
			return nil, err
		}
		count := map[string]int{}
		for _, c := range clients {
			count[c.Uplink]++
		}
		for _, d := range list {
			d.site = site.ID
			key := strings.ToLower(d.MAC)
			if key == "" || d.State != "ONLINE" {
				continue // the endpoint goes offline when nothing is reported for it
			}
			devices[key] = d
			var st uniFiStats
			if err := u.api.do(ctx, "GET", u.prefix+base+"/devices/"+url.PathEscape(d.ID)+"/statistics/latest", nil, &st); err != nil {
				var ae *apiError
				if errors.As(err, &ae) && ae.status == http.StatusNotFound {
					continue // it was removed a moment ago
				}
				return nil, err
			}
			out = append(out, u.sample(key, d, st, count[d.ID]))
		}
	}
	if !found && u.opt.Site != "" {
		return nil, fmt.Errorf("the controller has no site named %q", u.opt.Site)
	}
	u.devices = devices
	return out, nil
}

func (u *uniFi) sample(key string, d uniFiDevice, st uniFiStats, clients int) Sample {
	now := time.Now()
	m := proto.Metrics{TS: now.Unix(), Uptime: uint64(max(st.Uptime, 0)), Clients: &clients, Load5: st.Load5, Load15: st.Load15,
		Lacks: []string{proto.LacksSwap, proto.LacksProcs, proto.LacksDisks}}
	value := func(dst, src *float64, name string) {
		if src == nil {
			m.Lacks = append(m.Lacks, name)
		} else {
			*dst = round1(*src)
		}
	}
	value(&m.CPUPercent, st.CPU, proto.LacksCPU)
	value(&m.MemPercent, st.Memory, proto.LacksMem)
	if st.Load1 == nil {
		m.Lacks = append(m.Lacks, proto.LacksLoad)
	} else {
		m.Load1 = *st.Load1
	}
	if st.Uplink == nil {
		m.Lacks = append(m.Lacks, proto.LacksNet)
	} else { // bits per second, as in the API's speedMbps
		m.NetRxBps, m.NetTxBps = round1(st.Uplink.Rx/8), round1(st.Uplink.Tx/8)
	}
	for _, r := range st.Interfaces.Radios {
		m.Radios = append(m.Radios, proto.RadioStats{Band: strconv.FormatFloat(r.GHz, 'f', -1, 64) + " GHz", Retries: round1(r.Retries)})
	}
	info := proto.SystemInfo{
		Hostname: orElse(d.Name, d.MAC), OS: proto.ConnUniFi, Platform: "UniFi", PlatformFamily: strings.Join(d.Features, ", "), PlatformVersion: d.Firmware,
		Model: d.Model, Serial: d.MAC, Supports: []string{proto.JobScan},
	}
	if st.Uptime > 0 {
		info.BootTime = now.Unix() - st.Uptime
	}
	if d.IP != "" {
		info.IPs = []string{d.IP}
	}
	if u.opt.AllowChanges {
		info.Supports = append(info.Supports, proto.JobReboot)
	}
	return Sample{Key: key, Info: info, Metrics: m}
}

func (u *uniFi) device(key string) (uniFiDevice, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	d, ok := u.devices[key]
	if !ok {
		return d, errors.New("the controller doesn't list this device as online")
	}
	return d, nil
}

// Scan reports the controller's word for it: the API doesn't say which version
// is available, and can't install it.
func (u *uniFi) Scan(_ context.Context, key string) ([]proto.Update, error) {
	d, err := u.device(key)
	if err != nil {
		return nil, err
	}
	ups := []proto.Update{}
	if d.Updatable {
		ups = append(ups, proto.Update{ID: "firmware", Name: "UniFi firmware", Title: "Install it in the UniFi Network application", CurrentVersion: d.Firmware, Severity: "unspecified"})
	}
	return ups, nil
}

func (u *uniFi) Patch(context.Context, string, proto.PatchParams, io.Writer) (bool, error) {
	return false, ErrUnsupported
}

func (u *uniFi) Reboot(ctx context.Context, key string, out io.Writer) error {
	if !u.opt.AllowChanges {
		return ErrReadOnly
	}
	d, err := u.device(key)
	if err != nil {
		return err
	}
	u.mu.Lock()
	prefix := u.prefix
	u.mu.Unlock()
	if err := u.api.do(ctx, "POST", prefix+"/v1/sites/"+url.PathEscape(d.site)+"/devices/"+url.PathEscape(d.ID)+"/actions", map[string]string{"action": "RESTART"}, nil); err != nil {
		return err
	}
	fmt.Fprintln(out, "The controller is restarting the device.")
	return nil
}
