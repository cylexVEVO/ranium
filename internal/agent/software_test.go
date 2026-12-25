package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ranium/internal/proto"
)

func TestSoftwareHash(t *testing.T) {
	a := proto.Software{Name: "a", Version: "1"}
	b := proto.Software{Name: "b", Version: "1"}
	hash := func(platform string, items ...proto.Software) string {
		return newSoftwareReport(proto.SoftwareDeb, platform, "12", items).Hash
	}
	base := hash("debian", a, b)
	if hash("debian", b, a, a) != base {
		t.Error("order and duplicates changed the hash")
	}
	b.Version = "2"
	if hash("debian", a, b) == base {
		t.Error("a new version didn't change the hash")
	}
	if hash("debian", a) == base || hash("ubuntu", a, proto.Software{Name: "b", Version: "1"}) == base {
		t.Error("a removed package or another platform didn't change the hash")
	}
}

func TestSoftwareReportLimits(t *testing.T) {
	items := make([]proto.Software, proto.MaxSoftwareItems+5)
	for i := range items {
		items[i] = proto.Software{Name: strings.Repeat("x", i%7+1), Version: strings.Repeat("é", 300), Arch: string(rune('a' + i%26)), Source: json.Number(strings.Repeat("1", i%19+1)).String(), SourceVersion: strings.Repeat("z", i%101)}
	}
	items[0].Name = " bad\x00\xff\n"
	rep := newSoftwareReport(proto.SoftwareDeb, "", "", items)
	if len(rep.Items) != proto.MaxSoftwareItems || !rep.Truncated {
		t.Errorf("%d items, truncated %v", len(rep.Items), rep.Truncated)
	}
	if rep.Items[0].Name != "bad" {
		t.Errorf("name %q", rep.Items[0].Name)
	}
	if n := len(rep.Items[1].Version); n > proto.MaxSoftwareField {
		t.Errorf("version is %d bytes", n)
	}
}

// The agent sends its list only when asked, and holds off after a failure.
func TestSendSoftware(t *testing.T) {
	sent, status := 0, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rep proto.SoftwareReport
		if r.URL.Path != "/api/agent/software" || json.NewDecoder(r.Body).Decode(&rep) != nil || len(rep.Items) != 1 {
			t.Errorf("unexpected request %s: %+v", r.URL.Path, rep)
		}
		sent++
		w.WriteHeader(status)
	}))
	defer srv.Close()
	a := New(&Config{ServerURL: srv.URL, Token: "t"})
	ctx := context.Background()
	a.sendSoftware(ctx)
	if a.software.status() != nil || sent != 0 {
		t.Fatal("sent something before the first collection")
	}
	a.software.report = newSoftwareReport(proto.SoftwareDeb, "debian", "12", []proto.Software{{Name: "a"}})
	if st := a.software.status(); st == nil || st.Hash != a.software.report.Hash {
		t.Fatalf("status %+v", st)
	}
	status = http.StatusInternalServerError
	a.sendSoftware(ctx)
	a.sendSoftware(ctx)
	if sent != 1 {
		t.Errorf("sent %d times, want one try before the retry time", sent)
	}
}
