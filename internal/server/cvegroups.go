package server

import (
	"cmp"
	"slices"
	"strings"
)

// packageGroup sums up the CVEs of a source package.
type packageGroup struct {
	Package   string         `json:"package"`
	CVEs      int            `json:"cves"`
	Counts    map[string]int `json:"counts"`
	Fixable   int            `json:"fixable"`
	Endpoints int            `json:"endpoints"` // known to be affected
	Likely    int            `json:"likely"`    // others that likely are

	counts [sevCount]int
}

type packageGroups map[string]*packageGroup

// add counts a CVE for each of its packages.
func (g packageGroups) add(sources []string, severity uint8, fixable bool) {
	for _, name := range sources {
		p := g[name]
		if p == nil {
			p = &packageGroup{Package: name}
			g[name] = p
		}
		p.CVEs++
		p.counts[severity]++
		if fixable {
			p.Fixable++
		}
	}
}

// sorted returns the packages with the most of the worst CVEs first.
func (g packageGroups) sorted() []*packageGroup {
	out := make([]*packageGroup, 0, len(g))
	for _, p := range g {
		p.Counts = severityCounts(p.counts)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *packageGroup) int {
		for sev := sevCount - 1; sev >= 0; sev-- {
			if n := cmp.Compare(b.counts[sev], a.counts[sev]); n != 0 {
				return n
			}
		}
		return strings.Compare(a.Package, b.Package)
	})
	return out
}

// groupCVEs groups CVEs of the fleet by package.
func (r *vulnReport) groupCVEs(cves []*reportCVE, certainty string) []*packageGroup {
	groups, listed := packageGroups{}, make(map[*cveInfo]bool, len(cves))
	for _, c := range cves {
		groups.add(c.sources, c.severity, c.fixable)
		listed[c.cveInfo] = true
	}
	sure, likely := map[string]*bitset{}, map[string]*bitset{}
	for _, t := range r.targets {
		hosts := sure
		if t.likely != "" {
			hosts = likely
		}
		if certainty == "confirmed" && t.likely != "" || certainty == "likely" && t.likely == "" ||
			!slices.ContainsFunc(t.findings, func(f finding) bool { return listed[f.cve] }) {
			continue
		}
		if hosts[t.group] == nil {
			hosts[t.group] = &bitset{}
		}
		hosts[t.group].or(t.hosts)
	}
	for name, p := range groups {
		if h := sure[name]; h != nil {
			p.Endpoints = h.count()
		}
		if h := likely[name]; h != nil {
			p.Likely = h.count()
		}
	}
	return groups.sorted()
}
