package proto

import (
	"strings"
	"testing"
)

func TestSecretIsBound(t *testing.T) {
	pub, priv, err := NewRelayKey()
	if err != nil {
		t.Fatal(err)
	}
	in := ConnectionSecret{Type: ConnRouterOS, Address: "10.0.0.1", Username: "u", Password: "hunter22"}
	c := Connection{Type: ConnRouterOS, Address: "10.0.0.1"}
	if c.Secret, err = in.Seal(pub); err != nil || strings.Contains(c.Secret, "hunter22") {
		t.Fatal(c.Secret, err)
	}
	if got, err := OpenSecret(c, pub, priv); err != nil || got != in {
		t.Errorf("open: %+v, %v", got, err)
	}
	for _, bad := range []Connection{{Type: ConnRouterOS, Address: "evil", Secret: c.Secret}, {Type: ConnSNMP, Address: "10.0.0.1", Secret: c.Secret}, {Type: ConnRouterOS, Address: "10.0.0.1", Secret: "AAAA"}} {
		if got, err := OpenSecret(bad, pub, priv); err == nil || got != (ConnectionSecret{}) {
			t.Errorf("%+v opened: %+v", bad, got)
		}
	}
	pub2, priv2, _ := NewRelayKey()
	if _, err := OpenSecret(c, pub2, priv2); err == nil {
		t.Error("another relay opened the credentials")
	}
}
