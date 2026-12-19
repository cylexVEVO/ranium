package agent

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"ranium/internal/proto"
)

func TestCollector(t *testing.T) {
	c := &collector{pkgName: "test"}
	ctx := context.Background()
	si := c.info(ctx)
	if si.Hostname == "" || si.OS == "" {
		t.Fatalf("missing system info: %+v", si)
	}
	m := c.metrics(ctx)
	if m.MemTotal == 0 {
		t.Fatalf("missing memory metrics: %+v", m)
	}
	if len(m.Disks) == 0 {
		t.Fatalf("no filesystems reported")
	}
	for _, d := range m.Disks {
		t.Logf("%s %s %.1f%%", d.Mount, d.FSType, d.Percent)
	}
}

func TestProcSampler(t *testing.T) {
	ctx := context.Background()
	s := newProcSampler()
	s.snapshot(ctx)
	time.Sleep(300 * time.Millisecond)
	snap := s.snapshot(ctx)
	if snap.Total == 0 || len(snap.Procs) == 0 || len(snap.Procs) > proto.MaxLiveProcs {
		t.Fatalf("total=%d procs=%d", snap.Total, len(snap.Procs))
	}
	found := false
	for _, p := range snap.Procs {
		if p.PID == int32(os.Getpid()) {
			found = p.Name != "" && p.RSS > 0
		}
	}
	if !found && snap.Total <= proto.MaxLiveProcs {
		t.Errorf("own process missing or incomplete")
	}
	t.Logf("cpu=%.1f%% mem=%.1f%% total=%d running=%d top=%+v", snap.CPUPercent, snap.MemPercent, snap.Total, snap.Running, snap.Procs[0])
}

func TestCleanProcName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("names are only rebuilt from the command line on Linux")
	}
	for in, want := range map[string]string{
		"nginx":       "nginx",
		"Web Content": "Web Content",
		"/opt/chrome/chrome-headless-shell --type=renderer --headless=old": "chrome-headless-shell",
	} {
		if got := cleanProcName(in); got != want {
			t.Errorf("cleanProcName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPickBusiest(t *testing.T) {
	var list []*procEntry
	for i := 0; i < 300; i++ {
		list = append(list, &procEntry{info: proto.Process{PID: int32(i), CPUPercent: float64(300 - i)}})
	}
	// Idle on CPU but the biggest memory and disk users: must still be sent.
	list[299].info.RSS = 8 << 30
	list[298].info.IOWrite = 50 << 20
	got := pickBusiest(list, 150)
	if len(got) != 150 {
		t.Fatalf("got %d", len(got))
	}
	has := map[int32]bool{}
	for i, e := range got {
		has[e.info.PID] = true
		if i > 0 && e.info.CPUPercent > got[i-1].info.CPUPercent {
			t.Fatalf("not in CPU order at %d", i)
		}
	}
	if !has[0] || !has[299] || !has[298] {
		t.Errorf("missing top cpu/mem/io process: 0=%v 299=%v 298=%v", has[0], has[299], has[298])
	}
}
