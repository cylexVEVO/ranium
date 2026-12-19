package agent

import (
	"context"
	"testing"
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
