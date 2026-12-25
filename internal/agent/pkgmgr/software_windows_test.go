package pkgmgr

import (
	"context"
	"testing"

	"ranium/internal/proto"
)

// Reads this machine's registry; any Windows installation has some programs.
func TestSoftwareFromRegistry(t *testing.T) {
	kind, items, err := Software(context.Background())
	if err != nil || kind != proto.SoftwareWindows || len(items) == 0 {
		t.Fatalf("kind %q, %d items, err %v", kind, len(items), err)
	}
	for _, it := range items {
		if it.Name == "" {
			t.Errorf("entry without a name: %+v", it)
		}
	}
}
