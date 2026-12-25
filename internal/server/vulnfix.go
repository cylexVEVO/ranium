package server

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"ranium/internal/proto"
)

// vulnFix says how far a deployment can get rid of a CVE: what to install and
// where, and which endpoints stay affected, by reason.
type vulnFix struct {
	Packages  []string       `json:"packages"`  // update ids
	Endpoints []string       `json:"endpoints"` // ids of those that at least one of them helps
	Left      []*vulnLeftOut `json:"left"`
}

type vulnLeftOut struct {
	Reason    string        `json:"reason"`
	Endpoints []softwareRef `json:"endpoints"`
}

const (
	leftLikely    = "There are no advisories for its distribution, so it isn't known which update has the fix."
	leftNoFix     = "No fix has been published yet."
	leftPro       = "The fix needs Ubuntu Pro."
	leftInstalled = "A fixed kernel is already installed. The old one stays listed until it is removed. Restart first if it is still running."
	leftOlder     = "The update found by the latest scan doesn't contain the fix."
	leftNoUpdate  = "The latest scan found no update that fixes it."
	leftNoScan    = "The endpoint hasn't been scanned for updates yet."
)

// affectedPackage is a package, as advisories name it, on one endpoint. Several
// versions can be installed at once, which is normal for kernels.
type affectedPackage struct {
	source   *advisorySource
	pkg      string
	versions []string
	names    []string // installed packages
	fixed    string   // the newest version needed; empty: no fix yet
	pro      bool
	likely   bool // judged by another distribution's advisories
}

var (
	sideBySide = regexp.MustCompile(`^(linux|kernel)(-|$)`)
	kernelABI  = regexp.MustCompile(`^(\d+\.\d+\.\d+)[-.](\d+)`)
	binaryNMU  = regexp.MustCompile(`\+b\d+$`)
)

// planFix finds the pending updates that fix a CVE.
func (s *Server) planFix(rep *vulnReport, cve *cveInfo, eps []*Endpoint) *vulnFix {
	type key struct {
		slot        int
		pkg, module string
		likely      bool
	}
	found := map[key]*affectedPackage{}
	bySlot := map[int][]*affectedPackage{}
	for _, t := range rep.targets {
		for _, f := range t.findings {
			if f.cve != cve {
				continue
			}
			t.hosts.each(func(slot int) {
				k := key{slot, t.pkg, t.module, t.likely != ""}
				a := found[k]
				if a == nil {
					a = &affectedPackage{source: t.source, pkg: t.pkg, likely: t.likely != ""}
					found[k] = a
					bySlot[slot] = append(bySlot[slot], a)
				}
				a.versions = append(a.versions, t.version)
				a.names = addNames(a.names, t.names)
				if f.fixed != "" && (a.fixed == "" || t.source.compare(f.fixed, a.fixed) > 0) {
					a.fixed, a.pro = f.fixed, f.pro
				}
			})
		}
	}
	meta := s.kernelMetaPackages(bySlot)

	out := &vulnFix{Packages: []string{}, Endpoints: []string{}, Left: []*vulnLeftOut{}}
	left := map[string]*vulnLeftOut{}
	for _, e := range eps {
		h := rep.hosts[e.ID]
		if h == nil {
			continue
		}
		helped := false
		for _, a := range bySlot[h.slot] {
			ids, reason := a.updates(e, meta[e.ID])
			if !a.likely && a.fixed != "" && rep.hasFixedKernel(h.slot, a) {
				reason = leftInstalled
			}
			if reason == "" {
				out.Packages, helped = append(out.Packages, ids...), true
				continue
			}
			l := left[reason]
			if l == nil {
				l = &vulnLeftOut{Reason: reason}
				left[reason] = l
				out.Left = append(out.Left, l)
			}
			if n := len(l.Endpoints); n == 0 || l.Endpoints[n-1].ID != e.ID {
				l.Endpoints = append(l.Endpoints, refOf(e))
			}
		}
		if helped {
			out.Endpoints = append(out.Endpoints, e.ID)
		}
	}
	out.Packages = addNames(nil, out.Packages)
	slices.SortFunc(out.Left, func(a, b *vulnLeftOut) int {
		return cmp.Or(cmp.Compare(len(b.Endpoints), len(a.Endpoints)), cmp.Compare(a.Reason, b.Reason))
	})
	return out
}

// updates returns the endpoint's pending updates that contain the fix, or why
// there are none.
func (a *affectedPackage) updates(e *Endpoint, meta []metaPackage) (ids []string, reason string) {
	if a.likely {
		return nil, leftLikely
	}
	if a.fixed == "" {
		return nil, leftNoFix
	}
	older := false
	for _, u := range e.Updates {
		var ok bool
		switch {
		case slices.Contains(a.names, u.ID):
			ok = a.reaches(u)
		case slices.Contains(meta, metaPackage{u.ID, a.pkg}):
			ok = a.source.compare(kernelRelease(u.NewVersion), kernelRelease(a.fixed)) >= 0
		default:
			continue
		}
		if ok {
			ids = append(ids, u.ID)
		} else {
			older = true
		}
	}
	switch {
	case len(ids) > 0:
		return ids, ""
	case a.pro:
		return nil, leftPro
	case older:
		return nil, leftOlder
	case e.ScannedAt == 0:
		return nil, leftNoScan
	}
	return nil, leftNoUpdate
}

// reaches tells whether an update is at least the fixed version. Advisories may
// give the source package's version, and a few binary packages are numbered
// differently. Those can't be compared, so any newer version is taken; the next
// software report shows whether it helped.
func (a *affectedPackage) reaches(u proto.Update) bool {
	same := func(v string) bool {
		cur := binaryNMU.ReplaceAllString(u.CurrentVersion, "")
		if a.source.kind == proto.SoftwareRPM { // reported without the epoch
			return stripEpoch(cur) == stripEpoch(v)
		}
		return cur == binaryNMU.ReplaceAllString(v, "")
	}
	return !slices.ContainsFunc(a.versions, same) || a.source.compare(u.NewVersion, a.fixed) >= 0
}

// hasFixedKernel tells whether a fixed kernel is installed next to the
// affected one. Kernel updates don't replace the old version.
func (r *vulnReport) hasFixedKernel(slot int, a *affectedPackage) bool {
	return sideBySide.MatchString(a.pkg) && slices.ContainsFunc(r.targets, func(t *reportTarget) bool {
		return t.likely == "" && t.source == a.source && t.pkg == a.pkg && t.hosts.has(slot) && a.source.compare(t.version, a.fixed) >= 0
	})
}

// metaPackage is an installed package that brings in new kernels.
type metaPackage struct{ name, kernel string }

// kernelMetaPackages finds them by endpoint. Every Ubuntu kernel is a package
// of its own, linux-image-6.8.0-31-generic, that never gets a new version
// itself: the next one arrives as a dependency of linux-image-generic, which is
// built from the source package linux-meta.
func (s *Server) kernelMetaPackages(bySlot map[int][]*affectedPackage) map[string][]metaPackage {
	needed := false
	for _, as := range bySlot {
		needed = needed || slices.ContainsFunc(as, func(a *affectedPackage) bool { return a.source.key == "ubuntu" && kernelSource.MatchString(a.pkg) })
	}
	if !needed {
		return nil
	}
	out := map[string][]metaPackage{}
	x := &s.st.sw
	x.mu.RLock()
	defer x.mu.RUnlock()
	for _, it := range x.items {
		flavor, ok := strings.CutPrefix(it.Source, "linux-meta")
		if !ok || it.kind != proto.SoftwareDeb {
			continue
		}
		it.hosts.each(func(i int) {
			if i < len(x.slots) && x.slots[i] != nil {
				id := x.slots[i].EndpointID
				out[id] = append(out[id], metaPackage{it.Name, "linux" + flavor})
			}
		})
	}
	return out
}

// kernelRelease reduces an Ubuntu kernel's version to what it shares with its
// meta package: 5.15.0-91.101 and 5.15.0.91.88 are both 5.15.0-91.
func kernelRelease(v string) string {
	if m := kernelABI.FindStringSubmatch(v); m != nil {
		return m[1] + "-" + m[2]
	}
	return v
}
