package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranium/internal/proto"
)

// osvMirror serves zip archives the way OSV.dev's bucket does.
type osvMirror struct {
	*httptest.Server
	mu       sync.Mutex
	archives map[string][]byte // by ecosystem
	requests []string
	noRange  bool
	cut      int // drop the connection of this many range requests halfway
	onRange  func()
}

func newMirror(t *testing.T) *osvMirror {
	m := &osvMirror{archives: map[string][]byte{}}
	m.Server = httptest.NewServer(m)
	t.Cleanup(m.Close)
	return m
}

func (m *osvMirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	eco := strings.Split(strings.Trim(r.URL.Path, "/"), "/")[0]
	data, ok := m.archives[eco]
	m.requests = append(m.requests, r.Method+" "+r.URL.String()+" "+r.UserAgent()+" "+r.Header.Get("Range"))
	cut := r.Method == http.MethodGet && m.cut > 0 && len(m.requests) > 3
	if cut {
		m.cut--
	}
	if m.noRange {
		r.Header.Del("Range")
	}
	hook := m.onRange
	m.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%x"`, crc32.ChecksumIEEE(data)))
	if cut {
		w = &cutWriter{w, 40}
	}
	http.ServeContent(w, r, "", time.Unix(1_790_000_000, 0), bytes.NewReader(data))
	if hook != nil && r.Method == http.MethodGet {
		hook()
	}
}

type cutWriter struct {
	http.ResponseWriter
	left int
}

func (c *cutWriter) Write(b []byte) (int, error) {
	if len(b) > c.left {
		c.ResponseWriter.Write(b[:c.left])
		c.ResponseWriter.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	c.left -= len(b)
	return c.ResponseWriter.Write(b)
}

func (m *osvMirror) set(t *testing.T, eco string, files map[string]string) {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	var names []string
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		w, err := z.Create(n + ".json")
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(files[n]))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.archives[eco] = b.Bytes()
	m.mu.Unlock()
}

// record builds an OSV record. Each affected is "ecosystem|package|events",
// with events like "introduced=0 fixed=1.2", or without events.
func record(id, extra string, affected ...string) string {
	var out []string
	for _, a := range affected {
		f := strings.Split(a, "|")
		var ev []string
		for _, e := range strings.Fields(f[2]) {
			k, v, _ := strings.Cut(e, "=")
			ev = append(ev, fmt.Sprintf(`{%q:%q}`, k, v))
		}
		out = append(out, fmt.Sprintf(`{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[%s]}]}`, f[0], f[1], strings.Join(ev, ",")))
	}
	if extra != "" {
		extra += ","
	}
	return fmt.Sprintf(`{"id":%q,"published":"2026-11-01T00:00:00Z",%s"affected":[%s]}`, id, extra, strings.Join(out, ","))
}

func remote(m *osvMirror, eco string) *remoteZip {
	return &remoteZip{client: m.Client(), url: m.URL + "/" + eco + "/all.zip"}
}

func readAll(z *remoteZip) (map[string]string, error) {
	ctx := context.Background()
	if err := z.head(ctx); err != nil {
		return nil, err
	}
	if err := z.readDirectory(ctx); err != nil {
		return nil, err
	}
	var mu sync.Mutex
	got := map[string]string{}
	err := z.fetch(ctx, z.files, func(f zipFile, b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		got[f.name] = string(b)
		return nil
	})
	return got, err
}

func TestRemoteZip(t *testing.T) {
	files := map[string]string{"a": strings.Repeat("hello ", 100), "b": "x", "c": strings.Repeat("0123456789", 50)}
	check := func(t *testing.T, m *osvMirror) {
		t.Helper()
		got, err := readAll(remote(m, "Test"))
		if err != nil || len(got) != 3 || got["a.json"] != files["a"] || got["b.json"] != files["b"] || got["c.json"] != files["c"] {
			t.Fatalf("got %v, %v", got, err)
		}
	}
	wantErr := func(t *testing.T, m *osvMirror, want string) {
		t.Helper()
		if _, err := readAll(remote(m, "Test")); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
	setup := func(t *testing.T) *osvMirror {
		m := newMirror(t)
		m.set(t, "Test", files)
		return m
	}

	t.Run("read", func(t *testing.T) { check(t, setup(t)) })
	t.Run("resumes a broken connection", func(t *testing.T) {
		m := setup(t)
		m.cut = 1
		check(t, m)
	})
	t.Run("missing", func(t *testing.T) {
		m := setup(t)
		delete(m.archives, "Test")
		wantErr(t, m, "404")
	})
	t.Run("no range support", func(t *testing.T) {
		m := setup(t)
		m.noRange = true
		wantErr(t, m, "range requests")
	})
	t.Run("replaced meanwhile", func(t *testing.T) {
		m := setup(t)
		m.onRange = func() { m.set(t, "Test", map[string]string{"z": "new"}) }
		wantErr(t, m, "changed during")
	})
	t.Run("damaged file", func(t *testing.T) {
		m := setup(t)
		m.archives["Test"][45]++ // in the first file's data
		wantErr(t, m, "a.json")
	})
	t.Run("not a zip", func(t *testing.T) {
		m := setup(t)
		m.archives["Test"] = []byte("<html>blocked by the proxy</html>")
		wantErr(t, m, "not a valid zip")
	})

	// Directory entries that claim too much.
	patch := func(t *testing.T, at int, v uint32) *osvMirror {
		m := setup(t)
		b := m.archives["Test"]
		binary.LittleEndian.PutUint32(b[bytes.Index(b, []byte("PK\x01\x02"))+at:], v)
		return m
	}
	t.Run("huge unpacked size", func(t *testing.T) { wantErr(t, patch(t, 24, 1<<30), "too large") })
	t.Run("more data than the directory says", func(t *testing.T) { wantErr(t, patch(t, 24, 10), "damaged") })
	t.Run("offset outside", func(t *testing.T) { wantErr(t, patch(t, 42, 1<<30), "not a valid zip") })

	t.Run("zip64", func(t *testing.T) {
		m := setup(t)
		b := m.archives["Test"]
		end := len(b) - 22
		size, start := binary.LittleEndian.Uint32(b[end+12:]), binary.LittleEndian.Uint32(b[end+16:])
		le := binary.LittleEndian
		rec := make([]byte, 56)
		copy(rec, "PK\x06\x06")
		le.PutUint64(rec[4:], 44)
		le.PutUint64(rec[24:], 3)
		le.PutUint64(rec[32:], 3)
		le.PutUint64(rec[40:], uint64(size))
		le.PutUint64(rec[48:], uint64(start))
		loc := make([]byte, 20)
		copy(loc, "PK\x06\x07")
		le.PutUint64(loc[8:], uint64(end))
		eocd := slices.Clone(b[end:])
		le.PutUint16(eocd[8:], 0xffff)
		le.PutUint16(eocd[10:], 0xffff)
		le.PutUint32(eocd[12:], 0xffffffff)
		le.PutUint32(eocd[16:], 0xffffffff)
		m.archives["Test"] = slices.Concat(b[:end], rec, loc, eocd)
		check(t, m)
	})
}

func TestEcosystemRelease(t *testing.T) {
	for _, c := range []struct {
		source, eco, release string
		pro, ok              bool
	}{
		{"ubuntu", "Ubuntu:24.04:LTS", "24.04", false, true},
		{"ubuntu", "Ubuntu:25.10", "25.10", false, true},
		{"ubuntu", "Ubuntu:Pro:18.04:LTS", "18.04", true, true},
		{"ubuntu", "Ubuntu:Pro:FIPS-updates:22.04:LTS", "", true, false},
		{"ubuntu", "Debian:12", "", false, false},
		{"debian", "Debian:12", "12", false, true},
		{"debian", "Debian", "", false, false},
		{"alpine", "Alpine:v3.21", "3.21", false, true},
		{"alpine", "Alpine:edge", "", false, false},
		{"almalinux", "AlmaLinux:9", "9", false, true},
		{"rocky", "Rocky Linux:8", "8", false, true},
	} {
		release, pro, ok := sourceByKey(c.source).ecosystemRelease(c.eco)
		if ok != c.ok || ok && (release != c.release || pro != c.pro) {
			t.Errorf("%s: got %q %v %v", c.eco, release, pro, ok)
		}
	}
}

func TestRanges(t *testing.T) {
	for _, c := range []struct{ events, want string }{
		{"introduced=0", "[{  }]"},
		{"introduced=0 fixed=1.2", "[{ 1.2 }]"},
		{"fixed=1.2 introduced=0", "[{ 1.2 }]"},
		{"introduced=1.0 fixed=1.2 introduced=2.0 fixed=2.3", "[{1.0 1.2 } {2.0 2.3 }]"},
		{"introduced=0 fixed=1.2 fixed=1.4", "[{ 1.2 }]"},
		{"introduced=0 last_affected=1.2", "[{  1.2}]"},
		{"introduced=0 fixed=0", "[]"}, // Alpine: never affected
		{"introduced=0 fixed=0~rc1", "[{ 0~rc1 }]"},
		{"", "[]"},
	} {
		var evs []osvEvent
		for _, e := range strings.Fields(c.events) {
			k, v, _ := strings.Cut(e, "=")
			switch k {
			case "introduced":
				evs = append(evs, osvEvent{Introduced: v})
			case "fixed":
				evs = append(evs, osvEvent{Fixed: v})
			default:
				evs = append(evs, osvEvent{LastAffected: v})
			}
		}
		got, err := sourceByKey("debian").ranges(evs)
		if err != nil || fmt.Sprint(got) != c.want {
			t.Errorf("%q: got %v, %v, want %s", c.events, got, err, c.want)
		}
	}
	if _, err := sourceByKey("debian").ranges([]osvEvent{{Fixed: strings.Repeat("1", proto.MaxSoftwareField+1)}}); err == nil {
		t.Error("an oversized version was accepted")
	}
}

func TestCVSS3(t *testing.T) {
	// Scores published by NVD and the specification's examples.
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
		"CVSS:3.1/AV:N/AC:L":                           0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N":            0,
		"nonsense":                                     0,
	} {
		if got := cvss3(vector); got != want {
			t.Errorf("%s: got %v, want %v", vector, got, want)
		}
	}
	if sev, _ := recordSeverity([]osvSeverity{{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"Ubuntu", "low"}}); sev != sevLow {
		t.Errorf("the distribution's rating should win, got %s", sevNames[sev])
	}
}

func TestParseAdvisory(t *testing.T) {
	parse := func(source, data string, releases ...string) *advisory {
		t.Helper()
		wanted := map[string]bool{}
		for _, r := range releases {
			wanted[r] = true
		}
		a, err := sourceByKey(source).parse(zipFile{}, []byte(data), wanted)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := parse("debian", record("DEBIAN-CVE-2026-0001", `"details":"First. Second."`, "Debian:12|openssl|introduced=0 fixed=3.0.1-1", "Debian:13|openssl|introduced=0"), "12")
	if len(a.rows) != 1 || a.rows[0].fixed != "3.0.1-1" || !slices.Equal(a.cves, []string{"CVE-2026-0001"}) || !slices.Equal(a.releases, []string{"12", "13"}) || a.summary != "First." {
		t.Errorf("got %+v", a)
	}
	if a := parse("debian", record("DEBIAN-CVE-2026-0001", `"withdrawn":"2026-11-02T00:00:00Z"`, "Debian:12|openssl|introduced=0"), "12"); len(a.rows) != 0 {
		t.Errorf("withdrawn record was kept: %+v", a)
	}
	a = parse("rocky", record("RLSA-2026:1", `"summary":"Important: idm:DL1 and idm:client security update","upstream":["CVE-2026-0002","CVE-2026-0003"]`,
		"Rocky Linux:8|ipa|introduced=0 fixed=0:4.9-1.module+el8.1", "Rocky Linux:8|slapi-nis|introduced=0 fixed=0:0.60-1.el8"), "8")
	if a.severity != sevHigh || len(a.cves) != 2 || a.rows[0].module != "idm:DL1 idm:client" || a.rows[1].module != "" {
		t.Errorf("got %+v", a)
	}
	if a := parse("almalinux", record("ALSA-2026:1", `"summary":"Low: bug fix"`, "AlmaLinux:9|x|introduced=0 fixed=1"), "9"); len(a.rows) != 0 {
		t.Errorf("an advisory without CVEs was kept: %+v", a)
	}
	if _, err := sourceByKey("debian").parse(zipFile{}, []byte("{"), nil); err == nil {
		t.Error("invalid JSON was accepted")
	}
}
