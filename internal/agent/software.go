package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/host"

	"ranium/internal/agent/pkgmgr"
	"ranium/internal/proto"
)

const (
	softwareEvery = time.Hour // reading the package database is cheap
	softwareRetry = 5 * time.Minute
)

// softwareState holds the latest software collection. Every check-in carries
// its hash, and the server asks for the full list when its copy differs: after
// a change, but also if it lost the copy. Older servers ignore the hash and
// never ask.
type softwareState struct {
	mu      sync.Mutex
	report  *proto.SoftwareReport
	retryAt time.Time // don't resend before this, after a failure
}

func (s *softwareState) status() *proto.SoftwareStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.report == nil {
		return nil
	}
	return &proto.SoftwareStatus{Hash: s.report.Hash, CollectedAt: s.report.CollectedAt}
}

func (a *Agent) softwareLoop(ctx context.Context) error {
	for {
		a.collectSoftware(ctx)
		if !sleep(ctx, softwareEvery) {
			return ctx.Err()
		}
	}
}

func (a *Agent) collectSoftware(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	a.pkgMu.Lock() // a half-finished installation would be a misleading snapshot
	kind, items, err := pkgmgr.Software(cctx)
	a.pkgMu.Unlock()
	if err != nil {
		// Keep the previous list: failing to read it doesn't mean it is empty.
		if ctx.Err() == nil && !errors.Is(err, pkgmgr.ErrUnsupported) {
			log.Printf("software inventory: %v", err)
		}
		return
	}
	// Not from a.col.info: that is cached and belongs to the check-in loop.
	platform, _, version, _ := host.PlatformInformationWithContext(ctx)
	rep := newSoftwareReport(kind, platform, version, items)
	a.software.mu.Lock()
	if a.software.report == nil || a.software.report.Hash != rep.Hash {
		a.software.retryAt = time.Time{}
	}
	a.software.report = rep
	a.software.mu.Unlock()
}

func (a *Agent) sendSoftware(ctx context.Context) {
	a.software.mu.Lock()
	rep := a.software.report
	wait := time.Now().Before(a.software.retryAt)
	a.software.mu.Unlock()
	if rep == nil || wait {
		return
	}
	if err := a.do(ctx, "POST", "/api/agent/software", rep, nil); err != nil && ctx.Err() == nil {
		log.Printf("software inventory: %v", err)
		a.software.mu.Lock()
		a.software.retryAt = time.Now().Add(softwareRetry)
		a.software.mu.Unlock()
	}
}

// newSoftwareReport puts items in a canonical form, so that the hash depends
// only on what is installed.
func newSoftwareReport(kind, platform, platformVersion string, items []proto.Software) *proto.SoftwareReport {
	for i := range items {
		it := &items[i]
		for _, f := range []*string{&it.Name, &it.Version, &it.Arch, &it.Source, &it.SourceVersion, &it.Publisher, &it.Module} {
			*f = proto.CleanField(*f)
		}
	}
	items = slices.DeleteFunc(items, func(s proto.Software) bool { return s.Name == "" })
	slices.SortFunc(items, func(x, y proto.Software) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version), cmp.Compare(x.Arch, y.Arch),
			cmp.Compare(x.Source, y.Source), cmp.Compare(x.SourceVersion, y.SourceVersion),
			cmp.Compare(x.Publisher, y.Publisher), cmp.Compare(x.Module, y.Module))
	})
	items = slices.Compact(items)
	rep := &proto.SoftwareReport{Kind: kind, Platform: platform, PlatformVersion: platformVersion, Items: items}
	if len(items) > proto.MaxSoftwareItems {
		rep.Items, rep.Truncated = items[:proto.MaxSoftwareItems], true
	}
	b, _ := json.Marshal(rep) // the hash and time are still unset
	h := sha256.Sum256(b)
	rep.Hash = hex.EncodeToString(h[:])
	rep.CollectedAt = time.Now().Unix()
	return rep
}
