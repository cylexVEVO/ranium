package hardening

import (
	"context"
	"testing"
)

// Reads this machine's settings. Values that every Windows installation has
// show that the script works.
func TestFactsScript(t *testing.T) {
	f, err := readFacts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", *f)
	if f.ProductType < 1 || f.ProductType > 3 {
		t.Errorf("product type %d", f.ProductType)
	}
	if err := f.group("registry"); err != nil || f.EnableLUA == nil || f.RDPDenied == nil {
		t.Errorf("registry values are missing: %v", err)
	}
	if err := f.group("firewall"); err != nil || len(f.Firewall) != 3 {
		t.Errorf("firewall profiles %v: %v", f.Firewall, err)
	}
}
