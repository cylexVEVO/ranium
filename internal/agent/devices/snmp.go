package devices

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"ranium/internal/proto"
)

// snmp polls any device through the standard MIBs. It also knows the few
// vendor objects that UniFi access points and Linux-based devices need.
type snmp struct {
	opt  proto.ConnectionOptions
	dial func(ctx context.Context) (snmpConn, error)

	mu    sync.Mutex
	rates counters
}

// snmpConn reads values. OIDs have no leading dot.
type snmpConn interface {
	get(oids ...string) (map[string]gosnmp.SnmpPDU, error)
	// walk returns the values below an OID by what follows it.
	walk(oid string) (map[string]gosnmp.SnmpPDU, error)
	close()
}

const (
	oidDescr    = "1.3.6.1.2.1.1.1.0"
	oidUptime   = "1.3.6.1.2.1.1.3.0" // of the SNMP service; wraps after 497 days
	oidName     = "1.3.6.1.2.1.1.5.0"
	oidHrUptime = "1.3.6.1.2.1.25.1.1.0" // of the system

	oidIfDescr  = "1.3.6.1.2.1.2.2.1.2"
	oidIfType   = "1.3.6.1.2.1.2.2.1.3"
	oidIfSpeed  = "1.3.6.1.2.1.2.2.1.5"
	oidIfMAC    = "1.3.6.1.2.1.2.2.1.6"
	oidIfAdmin  = "1.3.6.1.2.1.2.2.1.7"
	oidIfOper   = "1.3.6.1.2.1.2.2.1.8"
	oidIfIn     = "1.3.6.1.2.1.2.2.1.10"
	oidIfInErr  = "1.3.6.1.2.1.2.2.1.14"
	oidIfOut    = "1.3.6.1.2.1.2.2.1.16"
	oidIfOutErr = "1.3.6.1.2.1.2.2.1.20"
	oidIfName   = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfHCIn   = "1.3.6.1.2.1.31.1.1.1.6"
	oidIfHCOut  = "1.3.6.1.2.1.31.1.1.1.10"
	oidIfHigh   = "1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias  = "1.3.6.1.2.1.31.1.1.1.18"

	oidIPIndex = "1.3.6.1.2.1.4.20.1.2"
	oidIPMask  = "1.3.6.1.2.1.4.20.1.3"
	// The next hop and interface of 0.0.0.0/0 in the two generations of the
	// route table. Only this row is read: the table can be huge.
	oidRouteHop      = "1.3.6.1.2.1.4.21.1.7.0.0.0.0"
	oidRouteIndex    = "1.3.6.1.2.1.4.21.1.2.0.0.0.0"
	oidCIDRRouteHop  = "1.3.6.1.2.1.4.24.4.1.4.0.0.0.0.0.0.0.0"
	oidCIDRRouteIdx  = "1.3.6.1.2.1.4.24.4.1.5.0.0.0.0.0.0.0.0"
	oidStorageType   = "1.3.6.1.2.1.25.2.3.1.2"
	oidStorageName   = "1.3.6.1.2.1.25.2.3.1.3"
	oidStorageUnit   = "1.3.6.1.2.1.25.2.3.1.4"
	oidStorageSize   = "1.3.6.1.2.1.25.2.3.1.5"
	oidStorageUsed   = "1.3.6.1.2.1.25.2.3.1.6"
	typeStorageRAM   = "1.3.6.1.2.1.25.2.1.2"
	typeStorageFixed = "1.3.6.1.2.1.25.2.1.4"
	oidCPULoad       = "1.3.6.1.2.1.25.3.3.1.2"

	oidEntitySoftware = "1.3.6.1.2.1.47.1.1.1.1.10.1"
	oidEntitySerial   = "1.3.6.1.2.1.47.1.1.1.1.11.1"
	oidEntityModel    = "1.3.6.1.2.1.47.1.1.1.1.13.1"

	// net-snmp, used by many Linux-based devices.
	oidUCDTotal   = "1.3.6.1.4.1.2021.4.5.0"
	oidUCDAvail   = "1.3.6.1.4.1.2021.4.6.0"
	oidUCDBuffers = "1.3.6.1.4.1.2021.4.14.0"
	oidUCDCached  = "1.3.6.1.4.1.2021.4.15.0"
	oidUCDLoad1   = "1.3.6.1.4.1.2021.10.1.3.1"
	oidUCDLoad5   = "1.3.6.1.4.1.2021.10.1.3.2"
	oidUCDLoad15  = "1.3.6.1.4.1.2021.10.1.3.3"
	oidUCDIdle    = "1.3.6.1.4.1.2021.11.11.0"

	// Ubiquiti: older firmware reports memory here, and UniFi access points
	// their model, firmware and the clients of each wireless network.
	oidFrogTotal     = "1.3.6.1.4.1.10002.1.1.1.1.1.0"
	oidFrogFree      = "1.3.6.1.4.1.10002.1.1.1.1.2.0"
	oidUniFiModel    = "1.3.6.1.4.1.41112.1.6.3.3.0"
	oidUniFiVersion  = "1.3.6.1.4.1.41112.1.6.3.6.0"
	oidUniFiStations = "1.3.6.1.4.1.41112.1.6.1.2.1.8"
)

func newSNMP(c proto.Connection, s proto.ConnectionSecret) (*snmp, error) {
	host, port := hostPort(c.Address, 161)
	return &snmp{opt: c.Options, dial: func(ctx context.Context) (snmpConn, error) {
		g := &gosnmp.GoSNMP{
			Target: host, Port: uint16(port), Context: ctx, Timeout: 3 * time.Second, Retries: 2,
			Version: gosnmp.Version2c, Community: s.Community, MaxOids: 20, MaxRepetitions: 20,
		}
		if s.Community == "" {
			usm := &gosnmp.UsmSecurityParameters{UserName: s.Username, AuthenticationProtocol: gosnmp.SHA, AuthenticationPassphrase: s.Password}
			g.Version, g.SecurityModel, g.SecurityParameters, g.MsgFlags = gosnmp.Version3, gosnmp.UserSecurityModel, usm, gosnmp.AuthNoPriv
			if s.Privacy != "" {
				usm.PrivacyProtocol, usm.PrivacyPassphrase, g.MsgFlags = gosnmp.AES, s.Privacy, gosnmp.AuthPriv
			}
		}
		if err := g.Connect(); err != nil {
			return nil, err
		}
		return &gosnmpConn{g}, nil
	}}, nil
}

func (s *snmp) Close() {}

type gosnmpConn struct{ g *gosnmp.GoSNMP }

func (c *gosnmpConn) close() { _ = c.g.Conn.Close() }

func (c *gosnmpConn) get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	for part := range slices.Chunk(oids, c.g.MaxOids) {
		p, err := c.g.Get(part)
		if err != nil {
			return nil, err
		}
		for _, v := range p.Variables {
			if v.Type != gosnmp.NoSuchObject && v.Type != gosnmp.NoSuchInstance && v.Type != gosnmp.Null {
				out[strings.TrimPrefix(v.Name, ".")] = v
			}
		}
	}
	return out, nil
}

func (c *gosnmpConn) walk(oid string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	err := c.g.BulkWalk(oid, func(v gosnmp.SnmpPDU) error {
		if len(out) >= 4096 {
			return errors.New("the device lists too many values")
		}
		out[strings.TrimPrefix(strings.TrimPrefix(v.Name, "."+oid), ".")] = v
		return nil
	})
	return out, err
}

func text(v gosnmp.SnmpPDU) string {
	switch x := v.Value.(type) {
	case []byte:
		return proto.CleanField(string(x))
	case string:
		return strings.TrimPrefix(x, ".")
	}
	return ""
}

func number(v gosnmp.SnmpPDU) uint64 {
	if v.Value == nil {
		return 0
	}
	switch v.Type {
	case gosnmp.OctetString, gosnmp.ObjectIdentifier, gosnmp.IPAddress:
		return 0
	}
	if n := gosnmp.ToBigInt(v.Value); n.Sign() > 0 {
		return n.Uint64()
	}
	return 0
}

func (s *snmp) Poll(ctx context.Context) ([]Sample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	sys, err := c.get(oidDescr, oidUptime, oidName)
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			return nil, errors.New("the device doesn't answer: check the address, that SNMP is turned on for this machine, and the community or login. A wrong community also gets no answer")
		}
		for _, v3 := range []error{gosnmp.ErrWrongDigest, gosnmp.ErrUnknownUsername, gosnmp.ErrDecryption, gosnmp.ErrUnknownSecurityLevel} {
			if errors.Is(err, v3) || strings.Contains(err.Error(), "not authentic") {
				return nil, errors.New("the device refused the SNMPv3 login: check the username and both passwords, and that it uses SHA and AES")
			}
		}
		return nil, err
	}
	if len(sys) == 0 {
		return nil, errors.New("the device answers but reveals nothing: check what the community or user may read")
	}
	more, err := c.get(oidHrUptime, oidEntitySoftware, oidEntitySerial, oidEntityModel,
		oidUCDTotal, oidUCDAvail, oidUCDBuffers, oidUCDCached, oidUCDLoad1, oidUCDLoad5, oidUCDLoad15, oidUCDIdle,
		oidFrogTotal, oidFrogFree, oidUniFiModel, oidUniFiVersion)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	ticks := number(sys[oidUptime])
	if t := number(more[oidHrUptime]); t > ticks {
		ticks = t
	}
	m := proto.Metrics{TS: now.Unix(), Uptime: ticks / 100, Lacks: []string{proto.LacksSwap, proto.LacksProcs}}
	descr := text(sys[oidDescr])
	info := proto.SystemInfo{
		Hostname: text(sys[oidName]), OS: proto.OSNetwork, Platform: "SNMP device", PlatformFamily: descr,
		PlatformVersion: orElse(text(more[oidUniFiVersion]), text(more[oidEntitySoftware])),
		Model:           orElse(text(more[oidUniFiModel]), text(more[oidEntityModel])), Serial: text(more[oidEntitySerial]),
		BootTime: now.Unix() - int64(m.Uptime),
	}
	switch {
	case more[oidUniFiModel].Value != nil:
		info.Platform = "UniFi"
	case strings.HasPrefix(descr, "RouterOS"):
		info.Platform, info.Model = "RouterOS", orElse(info.Model, strings.TrimSpace(strings.TrimPrefix(descr, "RouterOS")))
	}

	if err := s.readUsage(c, more, &m); err != nil {
		return nil, err
	}
	info.MemTotal = m.MemTotal
	index, err := s.readInterfaces(c, now, &m)
	if err != nil {
		return nil, err
	}
	ips, route, err := readAddresses(c)
	if err != nil {
		return nil, err
	}
	info.IPs = ips
	if !setTraffic(&m, s.opt.TrafficInterface, index[route]) {
		return nil, fmt.Errorf("the device has no interface named %q", s.opt.TrafficInterface)
	}
	stations, err := c.walk(oidUniFiStations)
	if err != nil {
		return nil, err
	}
	if len(stations) > 0 {
		n := 0
		for _, v := range stations {
			n += int(number(v))
		}
		m.Clients = &n
	}
	return []Sample{{Info: info, Metrics: m}}, nil
}

// readUsage fills in CPU, load, memory and storage.
func (s *snmp) readUsage(c snmpConn, v map[string]gosnmp.SnmpPDU, m *proto.Metrics) error {
	cpus, err := c.walk(oidCPULoad)
	if err != nil {
		return err
	}
	if len(cpus) > 0 {
		var sum uint64
		for _, p := range cpus {
			sum += number(p)
		}
		m.CPUPercent = round1(float64(sum) / float64(len(cpus)))
	} else if idle, ok := v[oidUCDIdle]; ok {
		m.CPUPercent = 100 - float64(min(number(idle), 100))
	} else {
		m.Lacks = append(m.Lacks, proto.LacksCPU)
	}

	if _, ok := v[oidUCDLoad1]; ok {
		for oid, dst := range map[string]*float64{oidUCDLoad1: &m.Load1, oidUCDLoad5: &m.Load5, oidUCDLoad15: &m.Load15} {
			*dst, _ = strconv.ParseFloat(text(v[oid]), 64)
		}
	} else {
		m.Lacks = append(m.Lacks, proto.LacksLoad)
	}

	types, err := c.walk(oidStorageType)
	if err != nil {
		return err
	}
	var ramUsed, ramTotal uint64
	if len(types) > 0 {
		cols := map[string]map[string]gosnmp.SnmpPDU{}
		for _, oid := range []string{oidStorageName, oidStorageUnit, oidStorageSize, oidStorageUsed} {
			if cols[oid], err = c.walk(oid); err != nil {
				return err
			}
		}
		for i, t := range types {
			unit := number(cols[oidStorageUnit][i])
			total, used := number(cols[oidStorageSize][i])*unit, number(cols[oidStorageUsed][i])*unit
			if total == 0 {
				continue
			}
			switch text(t) {
			case typeStorageRAM:
				if ramTotal == 0 {
					ramTotal, ramUsed = total, used
				}
			case typeStorageFixed:
				m.Disks = append(m.Disks, proto.DiskUsage{Mount: text(cols[oidStorageName][i]), Total: total, Used: used, Percent: percent(used, total)})
			}
		}
		slices.SortFunc(m.Disks, func(a, b proto.DiskUsage) int { return strings.Compare(a.Mount, b.Mount) })
	}
	if len(m.Disks) == 0 {
		m.Lacks = append(m.Lacks, proto.LacksDisks)
	}

	// Prefer net-snmp's values, which tell the disk cache from memory in use.
	if total := number(v[oidUCDTotal]) << 10; total > 0 {
		free := (number(v[oidUCDAvail]) + number(v[oidUCDBuffers]) + number(v[oidUCDCached])) << 10
		m.MemTotal, m.MemUsed = total, total-min(free, total)
	} else if ramTotal > 0 {
		m.MemTotal, m.MemUsed = ramTotal, ramUsed
	} else if total := number(v[oidFrogTotal]) << 10; total > 0 {
		m.MemTotal, m.MemUsed = total, total-min(number(v[oidFrogFree])<<10, total)
	} else {
		m.Lacks = append(m.Lacks, proto.LacksMem)
	}
	m.MemPercent = percent(m.MemUsed, m.MemTotal)
	return nil
}

// ifTypes names the common values of ifType.
var ifTypes = map[uint64]string{6: "ethernet", 23: "ppp", 53: "virtual", 71: "wireless", 131: "tunnel", 135: "vlan", 161: "bond", 209: "bridge"}

// readInterfaces fills in the interfaces and returns their names by index.
func (s *snmp) readInterfaces(c snmpConn, now time.Time, m *proto.Metrics) (map[string]string, error) {
	cols := map[string]map[string]gosnmp.SnmpPDU{}
	for _, oid := range []string{oidIfDescr, oidIfType, oidIfSpeed, oidIfMAC, oidIfAdmin, oidIfOper, oidIfInErr, oidIfOutErr, oidIfName, oidIfAlias, oidIfHigh, oidIfHCIn, oidIfHCOut} {
		var err error
		if cols[oid], err = c.walk(oid); err != nil {
			return nil, err
		}
	}
	in, out, wrap := cols[oidIfHCIn], cols[oidIfHCOut], uint64(0)
	if len(in) == 0 {
		var err error
		if in, err = c.walk(oidIfIn); err != nil {
			return nil, err
		}
		if out, err = c.walk(oidIfOut); err != nil {
			return nil, err
		}
		wrap = 1 << 32
	}
	order := make([]string, 0, len(cols[oidIfDescr]))
	for i := range cols[oidIfDescr] {
		order = append(order, i)
	}
	slices.SortFunc(order, func(a, b string) int {
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x - y
	})
	names, octets, taken := map[string]string{}, map[string][2]uint64{}, map[string]bool{}
	for _, i := range order {
		typ := number(cols[oidIfType][i])
		if typ == 24 { // loopback
			continue
		}
		name := orElse(orElse(text(cols[oidIfName][i]), text(cols[oidIfDescr][i])), "interface "+i)
		if name == "lo" { // RouterOS doesn't give it the loopback type
			continue
		}
		if taken[name] {
			name += " (" + i + ")"
		}
		taken[name], names[i] = true, name
		f := proto.InterfaceStats{
			Name: name, Type: ifTypes[typ], Comment: text(cols[oidIfAlias][i]), Up: number(cols[oidIfOper][i]) == 1, Disabled: number(cols[oidIfAdmin][i]) == 2,
			Speed: number(cols[oidIfHigh][i]) * 1_000_000, Errors: number(cols[oidIfInErr][i]) + number(cols[oidIfOutErr][i]),
		}
		if f.Speed == 0 {
			f.Speed = number(cols[oidIfSpeed][i])
		}
		if b, ok := cols[oidIfMAC][i].Value.([]byte); ok && len(b) == 6 && !bytes.Equal(b, make([]byte, 6)) {
			f.MAC = strings.ToUpper(net.HardwareAddr(b).String())
		}
		m.Interfaces = append(m.Interfaces, f)
		octets[name] = [2]uint64{number(in[i]), number(out[i])}
	}
	m.Interfaces = limitInterfaces(m.Interfaces)
	s.rates.rates(now, m.Interfaces, octets, wrap)
	return names, nil
}

// readAddresses returns the IPv4 addresses and the index of the interface that
// the default route uses, if the device tells.
func readAddresses(c snmpConn) (ips []string, route string, err error) {
	index, err := c.walk(oidIPIndex)
	if err != nil {
		return nil, "", err
	}
	masks, err := c.walk(oidIPMask)
	if err != nil {
		return nil, "", err
	}
	for ip := range index {
		if a, err := netip.ParseAddr(ip); err == nil && !a.IsLoopback() && !a.IsUnspecified() {
			ips = append(ips, ip)
		}
	}
	slices.Sort(ips)
	first := func(oids ...string) (string, error) {
		for _, oid := range oids {
			rows, err := c.walk(oid)
			if err != nil {
				return "", err
			}
			for _, v := range rows {
				if s := text(v); s != "" && s != "0.0.0.0" {
					return s, nil
				}
				if n := number(v); n > 0 {
					return strconv.FormatUint(n, 10), nil
				}
			}
		}
		return "", nil
	}
	if route, err = first(oidCIDRRouteIdx, oidRouteIndex); err != nil || route != "" {
		return ips, route, err
	}
	// Some devices, RouterOS among them, give only the next hop: find the
	// interface on whose network it is.
	hop, err := first(oidCIDRRouteHop, oidRouteHop)
	if err != nil {
		return ips, "", err
	}
	gw, err := netip.ParseAddr(hop)
	if err != nil {
		return ips, "", nil
	}
	for _, ip := range ips {
		mask := net.ParseIP(text(masks[ip])).To4()
		if mask == nil {
			continue
		}
		bits, _ := net.IPMask(mask).Size()
		if p, err := netip.MustParseAddr(ip).Prefix(bits); err == nil && p.Contains(gw) {
			return ips, strconv.FormatUint(number(index[ip]), 10), nil
		}
	}
	return ips, "", nil
}

func (s *snmp) Scan(context.Context, string) ([]proto.Update, error) { return nil, ErrUnsupported }
func (s *snmp) Patch(context.Context, string, proto.PatchParams, io.Writer) (bool, error) {
	return false, ErrUnsupported
}
func (s *snmp) Reboot(context.Context, string, io.Writer) error { return ErrUnsupported }
