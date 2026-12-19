package agent

import (
	"context"
	"log"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"

	"ranium/internal/proto"
)

// Live process streaming: the server sets PollResponse.LiveProcesses while
// someone has the process view open. The agent then posts a snapshot every
// couple of seconds, and each reply says whether to keep going, so the
// stream stops as soon as nobody is watching.

const maxLiveDuration = 2 * time.Hour // hard stop, whatever the server says

func (a *Agent) startLive(ctx context.Context) {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	if a.live {
		return
	}
	a.live = true
	go func() {
		defer func() {
			a.liveMu.Lock()
			a.live = false
			a.liveMu.Unlock()
		}()
		a.streamProcesses(ctx)
	}()
}

func (a *Agent) streamProcesses(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, maxLiveDuration)
	defer cancel()
	s := newProcSampler()
	s.snapshot(ctx) // prime the CPU counters
	wait := time.Second
	fails := 0
	for {
		if !sleep(ctx, wait) {
			return
		}
		snap := s.snapshot(ctx)
		var ack proto.LiveAck
		if err := a.doTimeout(ctx, 15*time.Second, "POST", "/api/agent/processes", snap, &ack); err != nil {
			if fails++; fails >= 3 {
				log.Printf("live processes: %v; stopping", err)
				return
			}
			wait = 5 * time.Second
			continue
		}
		fails = 0
		if !ack.Continue {
			return
		}
		wait = time.Duration(min(max(ack.Interval, 1), 10)) * time.Second
	}
}

// procSampler keeps process handles between snapshots: CPU usage is the
// delta of CPU time since the previous sample, and per-process details that
// never change (name, user, command line) are looked up once.
type procSampler struct {
	procs   map[int32]*procEntry
	lastCPU *cpu.TimesStat
}

type procEntry struct {
	p       *process.Process
	created int64
	static  bool // name, user, cmdline, ppid loaded
	info    proto.Process
	ioR     uint64 // cumulative disk bytes at ioAt
	ioW     uint64
	ioAt    time.Time
}

func newProcSampler() *procSampler { return &procSampler{procs: map[int32]*procEntry{}} }

func (s *procSampler) snapshot(ctx context.Context) proto.ProcessSnapshot {
	snap := proto.ProcessSnapshot{Time: time.Now().Unix()}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		snap.MemTotal, snap.MemUsed, snap.MemPercent = vm.Total, vm.Used, round1(vm.UsedPercent)
	}
	if l, err := load.AvgWithContext(ctx); err == nil {
		snap.Load1 = l.Load1
	}
	if t, err := cpu.TimesWithContext(ctx, false); err == nil && len(t) > 0 {
		snap.CPUPercent = cpuBusy(s.lastCPU, &t[0])
		s.lastCPU = &t[0]
	}

	pids, err := process.PidsWithContext(ctx)
	if err != nil {
		return snap
	}
	snap.Total = len(pids)
	now := time.Now()
	seen := make(map[int32]bool, len(pids))
	list := make([]*procEntry, 0, len(pids))
	for _, pid := range pids {
		seen[pid] = true
		e := s.procs[pid]
		if e == nil {
			p, err := process.NewProcessWithContext(ctx, pid)
			if err != nil {
				continue
			}
			e = &procEntry{p: p}
			e.created, _ = p.CreateTimeWithContext(ctx)
			s.procs[pid] = e
		}
		// Cheap, changing values for every process; enough to rank them.
		e.info.PID = pid
		e.info.CPUPercent, _ = e.p.PercentWithContext(ctx, 0)
		e.info.CPUPercent = round1(e.info.CPUPercent)
		if mi, err := e.p.MemoryInfoWithContext(ctx); err == nil {
			e.info.RSS = mi.RSS
			if snap.MemTotal > 0 {
				e.info.MemPercent = round1(float64(mi.RSS) / float64(snap.MemTotal) * 100)
			}
		}
		e.sampleIO(ctx, now)
		snap.IORead += e.info.IORead
		snap.IOWrite += e.info.IOWrite
		list = append(list, e)
	}
	for pid := range s.procs {
		if !seen[pid] {
			delete(s.procs, pid)
		}
	}

	for _, e := range list {
		if st, err := e.p.StatusWithContext(ctx); err == nil && len(st) > 0 && st[0] == process.Running {
			snap.Running++
		}
	}
	list = pickBusiest(list, proto.MaxLiveProcs)

	// Details only for the processes that are sent.
	snap.Procs = make([]proto.Process, 0, len(list))
	for _, e := range list {
		if !e.static {
			e.static = true
			name, _ := e.p.NameWithContext(ctx)
			e.info.Name = cleanProcName(name)
			e.info.User, _ = e.p.UsernameWithContext(ctx)
			e.info.PPID, _ = e.p.PpidWithContext(ctx)
			cmd, _ := e.p.CmdlineWithContext(ctx)
			if len(cmd) > 300 {
				cmd = cmd[:300] + "…"
			}
			e.info.Cmdline = cmd
			e.info.Started = e.created / 1000
		}
		if st, err := e.p.StatusWithContext(ctx); err == nil && len(st) > 0 {
			e.info.Status = st[0]
		}
		e.info.Threads, _ = e.p.NumThreadsWithContext(ctx)
		snap.Procs = append(snap.Procs, e.info)
	}
	return snap
}

// sampleIO turns cumulative disk I/O counters into per-second rates.
// Reading other users' counters needs root, which the agent service has.
func (e *procEntry) sampleIO(ctx context.Context, now time.Time) {
	io, err := e.p.IOCountersWithContext(ctx)
	if err != nil {
		return
	}
	// Linux: storage traffic only (read_bytes/write_bytes), not pipes and
	// sockets. Windows only reports all I/O, as Task Manager does.
	r, w := io.DiskReadBytes, io.DiskWriteBytes
	if runtime.GOOS == "windows" {
		r, w = io.ReadBytes, io.WriteBytes
	}
	if !e.ioAt.IsZero() && r >= e.ioR && w >= e.ioW {
		if dt := now.Sub(e.ioAt).Seconds(); dt > 0 {
			e.info.IORead = uint64(float64(r-e.ioR) / dt)
			e.info.IOWrite = uint64(float64(w-e.ioW) / dt)
		}
	}
	e.ioR, e.ioW, e.ioAt = r, w, now
}

// pickBusiest keeps up to n processes: mostly the top CPU users, but always
// the biggest memory and disk users too, so a process that is heavy on one
// resource is never hidden by the cut-off. Returned in CPU order.
func pickBusiest(list []*procEntry, n int) []*procEntry {
	if len(list) <= n {
		sortBy(list, func(p *proto.Process) float64 { return p.CPUPercent })
		return list
	}
	picked := make(map[*procEntry]bool, n)
	take := func(key func(*proto.Process) float64, k int) {
		sortBy(list, key)
		for _, e := range list {
			if k == 0 || len(picked) == n {
				return
			}
			if !picked[e] {
				picked[e] = true
				k--
			}
		}
	}
	take(func(p *proto.Process) float64 { return float64(p.RSS) }, n/6)
	take(func(p *proto.Process) float64 { return float64(p.IORead + p.IOWrite) }, n/6)
	take(func(p *proto.Process) float64 { return p.CPUPercent }, n)
	out := make([]*procEntry, 0, n)
	for _, e := range list { // list is in CPU order after the last take
		if picked[e] {
			out = append(out, e)
		}
	}
	return out
}

// sortBy sorts descending by key, then by memory.
func sortBy(list []*procEntry, key func(*proto.Process) float64) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := key(&list[i].info), key(&list[j].info)
		if a != b {
			return a > b
		}
		return list[i].info.RSS > list[j].info.RSS
	})
}

// cleanProcName shortens names gopsutil rebuilt from the command line (Linux
// truncates comm to 15 characters), which programs like Chrome rewrite into
// one long string: keep the executable's base name.
func cleanProcName(n string) string {
	if runtime.GOOS != "windows" && len(n) > 15 && strings.ContainsRune(n, ' ') {
		n = filepath.Base(strings.Fields(n)[0])
	}
	if len(n) > 64 {
		n = n[:64]
	}
	return n
}

// cpuBusy is the share of non-idle CPU time between two samples.
func cpuBusy(prev, cur *cpu.TimesStat) float64 {
	if prev == nil {
		return 0
	}
	total := func(t *cpu.TimesStat) float64 {
		return t.User + t.System + t.Idle + t.Nice + t.Iowait + t.Irq + t.Softirq + t.Steal
	}
	dt := total(cur) - total(prev)
	if dt <= 0 {
		return 0
	}
	idle := (cur.Idle + cur.Iowait) - (prev.Idle + prev.Iowait)
	return round1(min(max((dt-idle)/dt*100, 0), 100))
}
