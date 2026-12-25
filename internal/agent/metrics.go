package agent

import (
	"context"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"ranium/internal/proto"
)

type collector struct {
	pkgName  string
	relayKey string
	lastNet  time.Time
	lastRx   uint64
	lastTx   uint64
	infoMemo *proto.SystemInfo
	infoAt   time.Time
}

func (c *collector) info(ctx context.Context) proto.SystemInfo {
	// Static-ish info is refreshed every 10 minutes; IPs and hostname can change.
	if c.infoMemo != nil && time.Since(c.infoAt) < 10*time.Minute {
		return *c.infoMemo
	}
	si := proto.SystemInfo{
		OS: runtime.GOOS, Arch: runtime.GOARCH, PkgManager: c.pkgName, PatchPolicy: proto.PatchPolicyVersion, Hardening: proto.HardeningVersion, AgentVersion: Version, AgentSHA256: SelfSHA256(),
		Relay: proto.RelayVersion, RelayKey: c.relayKey,
	}
	if h, err := host.InfoWithContext(ctx); err == nil {
		si.Hostname = h.Hostname
		si.Platform = h.Platform
		si.PlatformFamily = h.PlatformFamily
		si.PlatformVersion = h.PlatformVersion
		si.KernelVersion = h.KernelVersion
		si.BootTime = int64(h.BootTime)
	}
	if ci, err := cpu.InfoWithContext(ctx); err == nil && len(ci) > 0 {
		si.CPUModel = strings.TrimSpace(ci[0].ModelName)
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		si.CPUCores = n
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		si.MemTotal = vm.Total
	}
	si.IPs = ips(ctx)
	c.infoMemo, c.infoAt = &si, time.Now()
	return si
}

func ips(ctx context.Context) []string {
	ifs, err := net.InterfacesWithContext(ctx)
	if err != nil {
		return nil
	}
	var out []string
	for _, i := range ifs {
		if hasFlag(i.Flags, "loopback") || !hasFlag(i.Flags, "up") {
			continue
		}
		for _, a := range i.Addrs {
			p, err := netip.ParsePrefix(a.Addr)
			if err != nil {
				continue
			}
			ip := p.Addr()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, ip.String())
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return !strings.Contains(out[i], ":") && strings.Contains(out[j], ":") })
	return out
}

func hasFlag(flags []string, f string) bool {
	for _, x := range flags {
		if x == f {
			return true
		}
	}
	return false
}

var skipFS = map[string]bool{
	"squashfs": true, "tmpfs": true, "devtmpfs": true, "proc": true, "sysfs": true, "cgroup": true, "cgroup2": true,
	"nsfs": true, "ramfs": true, "efivarfs": true, "autofs": true, "devpts": true, "mqueue": true, "debugfs": true,
	"tracefs": true, "securityfs": true, "pstore": true, "bpf": true, "configfs": true, "fusectl": true, "hugetlbfs": true,
	"binfmt_misc": true, "selinuxfs": true, "fuse.lxcfs": true, "fuse.snapfuse": true, "rootfs": true, "shm": true, "fuse.portal": true, "fuse.gvfsd-fuse": true, "nfsd": true, "rpc_pipefs": true, "iso9660": true,
}

func disks(ctx context.Context) []proto.DiskUsage {
	// all=true: gopsutil otherwise drops "nodev" filesystems, including a tmpfs/overlay root.
	parts, err := disk.PartitionsWithContext(ctx, true)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []proto.DiskUsage
	for _, p := range parts {
		mp := p.Mountpoint
		if (skipFS[p.Fstype] && mp != "/") || seen[p.Device] {
			continue
		}
		if runtime.GOOS != "windows" && (strings.HasPrefix(mp, "/snap") || strings.HasPrefix(mp, "/run") || strings.HasPrefix(mp, "/sys") ||
			strings.HasPrefix(mp, "/proc") || strings.HasPrefix(mp, "/dev") || strings.HasPrefix(mp, "/etc/") || strings.HasPrefix(mp, "/var/lib/docker") ||
			strings.HasPrefix(mp, "/var/lib/containers")) {
			continue
		}
		u, err := disk.UsageWithContext(ctx, mp)
		if err != nil || u.Total == 0 {
			continue
		}
		seen[p.Device] = true
		out = append(out, proto.DiskUsage{Mount: mp, FSType: p.Fstype, Total: u.Total, Used: u.Used, Percent: round1(u.UsedPercent)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

func (c *collector) metrics(ctx context.Context) proto.Metrics {
	m := proto.Metrics{TS: time.Now().Unix()}
	if p, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(p) > 0 {
		m.CPUPercent = round1(p[0])
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		m.MemUsed, m.MemTotal, m.MemPercent = vm.Used, vm.Total, round1(vm.UsedPercent)
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil {
		m.SwapPercent = round1(sw.UsedPercent)
	}
	if runtime.GOOS != "windows" {
		if l, err := load.AvgWithContext(ctx); err == nil {
			m.Load1, m.Load5, m.Load15 = l.Load1, l.Load5, l.Load15
		}
	}
	m.Disks = disks(ctx)
	if io, err := net.IOCountersWithContext(ctx, false); err == nil && len(io) > 0 {
		now := time.Now()
		if !c.lastNet.IsZero() {
			dt := now.Sub(c.lastNet).Seconds()
			if dt > 0 && io[0].BytesRecv >= c.lastRx && io[0].BytesSent >= c.lastTx {
				m.NetRxBps = round1(float64(io[0].BytesRecv-c.lastRx) / dt)
				m.NetTxBps = round1(float64(io[0].BytesSent-c.lastTx) / dt)
			}
		}
		c.lastNet, c.lastRx, c.lastTx = now, io[0].BytesRecv, io[0].BytesSent
	}
	if pids, err := process.PidsWithContext(ctx); err == nil {
		m.Procs = len(pids)
	}
	if up, err := host.UptimeWithContext(ctx); err == nil {
		m.Uptime = up
	}
	return m
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
