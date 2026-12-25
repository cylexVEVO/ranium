package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStopOverride(t *testing.T) {
	o := stopOverride{filepath.Join(t.TempDir(), "d", "f"), "ours"}
	for _, want := range []bool{true, false} {
		if changed, err := o.write(true); changed != want || err != nil {
			t.Fatalf("changed %v, %v", changed, err)
		}
	}
	_ = os.WriteFile(o.path, []byte("theirs"), 0o644)
	if changed, _ := o.write(false); changed {
		t.Error("replaced the administrator's file")
	}
	if o.remove(); !isFile(o.path) {
		t.Error("removed the administrator's file")
	}
	_, _ = o.write(true)
	if o.remove(); isFile(o.path) {
		t.Error("left its own file")
	}
}

func isFile(p string) bool { _, err := os.Stat(p); return err == nil }
