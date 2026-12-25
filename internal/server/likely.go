package server

import (
	"cmp"
	"database/sql"
	"regexp"
	"slices"
	"strings"

	"ranium/internal/proto"
	"ranium/internal/vercmp"
)

// Likely CVEs.
//
// Some endpoints run a distribution without usable advisories. Their packages
// are compared with the advisories of the others instead: if one of those
// distributions has shipped the same upstream version of a package, its CVEs
// likely apply here too.
//
// That is a guess, since a distribution can fix a CVE without changing the
// upstream version. So these results are marked, are never counted as
// confirmed, and don't promise that an update fixes them.
//
// Relatives, such as RHEL and AlmaLinux, also number their builds alike. Then
// it can be told whether a build has the fix, and more distant distributions
// aren't asked.
//
// Distributions list every CVE of the kernel, thousands for a single version,
// so the likely ones are summed up unless they are asked for.

// lineRe finds which distribution's numbering a build follows, as in
// 3.0.7-25.el9_3, 3.0.11-1~deb12u2 and 3.0.13-0ubuntu3.5.
var lineRe = regexp.MustCompile(`[\d._+~-](el\d+|fc\d+|amzn\d+|deb\d+|ubuntu)`)

func versionLine(v string) string {
	if m := lineRe.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

// build is what two versions have in common if they can be compared in full.
// With only upstream set, it stands for any build of that version.
type build struct{ upstream, kind, line string }

func buildOf(kind, version string) build {
	return build{vercmp.Upstream(version), kind, versionLine(version)}
}

type buildSet map[build]bool

func (s buildSet) add(kind, version string) {
	b := buildOf(kind, version)
	s[b], s[build{upstream: b.upstream}] = true, true
}

// comparable tells whether the installed version and one from the advisories
// are numbered alike.
func (k targetKey) comparable(v string) bool {
	return k.likely == "" || k.likely == k.source.kind && versionLine(k.version) == versionLine(v)
}

// compare orders the installed version and one from the advisories.
func (k targetKey) compare(v string) int {
	if k.comparable(v) {
		return k.source.compare(k.version, v)
	}
	// The most lenient of the three about what a version looks like.
	return vercmp.RPM(vercmp.Upstream(k.version), vercmp.Upstream(v))
}

// firstBuild matches the revision of the first package of an upstream version,
// by kind. A fix in it nearly always came with that version, while one in a
// later revision was added by the distribution. Updates of a stable release to
// a new upstream version count as well: 15.5-0+deb12u1, 3.0.14-1~deb12u1,
// 16.4-0ubuntu0.24.04.1. But 1+deb12u1 and 0ubuntu3.5 are patches.
var firstBuild = map[string]*regexp.Regexp{
	proto.SoftwareDeb: regexp.MustCompile(`-(1|0\.1|1~deb\d+u1|0\+deb\d+u1|0ubuntu1|0ubuntu0\.\d\d\.\d\d\.1)$`),
	proto.SoftwareAPK: regexp.MustCompile(`-r0$`),
	proto.SoftwareRPM: regexp.MustCompile(`-1\.el\d+(_\d+)?(\.alma(\.\d+)?)?$`),
}

// hasFix tells whether the installed version includes a fix. Another
// distribution's build of the same upstream version only does if the fix came
// with that version.
func (k targetKey) hasFix(fixed string) bool {
	n := k.compare(fixed)
	return n > 0 || n == 0 && (k.comparable(fixed) || firstBuild[k.source.kind].MatchString(fixed))
}

// uncoveredItem is a package on endpoints without advisories.
type uncoveredItem struct {
	*softwareItem
	hosts bitset // only those endpoints
}

// likelyKeys returns what to match for a package from another distribution.
func likelyKeys(src *advisorySource, release string, it *softwareItem) []targetKey {
	if it.Module == "" && strings.Contains(it.Version, ".module") {
		return nil // as in targetsFor
	}
	k := targetKey{source: src, release: release, pkg: cmp.Or(it.Source, it.Name), version: cmp.Or(it.SourceVersion, it.Version), module: it.Module, likely: it.kind}
	if it.kind == proto.SoftwareDeb {
		// Kernels need the same care as on covered endpoints.
		native := src
		if src.kind != proto.SoftwareDeb {
			native = sourceByKey("debian")
		}
		keys, _ := targetsFor(native, release, it)
		if len(keys) == 0 {
			return nil
		}
		k.pkg, k.version = keys[0].pkg, keys[0].version
	}
	var keys []targetKey
	add := func(k targetKey) {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	// AlmaLinux goes by binary package, but only other rpm distributions name
	// those alike. Elsewhere the source's name is the better guess.
	if it.kind != proto.SoftwareRPM || src.key != "almalinux" {
		add(k)
	}
	if it.kind == proto.SoftwareRPM && src.kind == proto.SoftwareRPM {
		bin := k
		bin.pkg, bin.version = it.Name, it.Version
		add(bin)
	}
	for _, name := range otherNames(it.kind, k.pkg, it.Name, src.kind) {
		alias := k
		alias.pkg = name
		add(alias)
	}
	return keys
}

// pkgKey is a package of one release, as numbered in the advisory database.
type pkgKey struct{ release, pkg int64 }

func (ix *advisoryIndex) key(k targetKey) pkgKey {
	return pkgKey{ix.releases[k.source.key][k.release], ix.packages[k.pkg]}
}

// findLikely returns the targets for endpoints without advisories, given
// those of the others.
func (m *vulnMatcher) findLikely(db *sql.DB, ix *advisoryIndex, covered []*reportTarget, items []uncoveredItem) ([]*reportTarget, error) {
	if len(items) == 0 {
		return nil, nil
	}
	// What the releases have shipped shows in the fixes they published, and
	// in what the covered endpoints have installed.
	installed := map[pkgKey]buildSet{}
	for _, t := range covered {
		k := ix.key(t.targetKey)
		if installed[k] == nil {
			installed[k] = buildSet{}
		}
		installed[k].add(t.source.kind, t.version)
	}
	q, err := db.Prepare(`SELECT DISTINCT fixed FROM affected WHERE release=? AND package=? AND fixed<>''`)
	if err != nil {
		return nil, err
	}
	defer q.Close()

	targets := map[targetKey]*reportTarget{}
	for _, it := range items {
		var near, distant []targetKey
		for _, src := range advisorySources {
			for _, release := range ix.stored[src.key] {
				if ix.releases[src.key][release] == 0 {
					continue
				}
				for _, k := range likelyKeys(src, release, it.softwareItem) {
					id := ix.key(k)
					if id.pkg == 0 || k.version == "" {
						continue
					}
					published, err := m.publishedBuilds(q, id, src.kind)
					if err != nil {
						return nil, err
					}
					b := buildOf(it.kind, k.version)
					switch anyBuild := (build{upstream: b.upstream}); {
					case published[b] || installed[id][b]:
						near = append(near, k)
					case vagueKernel(k.pkg, b.upstream):
					case published[anyBuild] || installed[id][anyBuild]:
						distant = append(distant, k)
					}
				}
			}
		}
		if len(near) == 0 {
			near = distant
		}
		for _, k := range near {
			t := targets[k]
			if t == nil {
				t = &reportTarget{targetKey: k, group: cmp.Or(it.Source, it.Name), kernel: isKernel(cmp.Or(it.Source, it.Name))}
				targets[k] = t
			}
			t.hosts.or(it.hosts)
			if !slices.Contains(t.names, it.Name) {
				t.names = append(t.names, it.Name)
			}
		}
	}
	return sortedTargets(targets), nil
}

// publishedBuilds returns the builds a release's advisories mention as fixes.
// They are remembered until the advisories change.
func (m *vulnMatcher) publishedBuilds(q *sql.Stmt, k pkgKey, kind string) (buildSet, error) {
	if s, ok := m.published[k]; ok {
		return s, nil
	}
	rows, err := q.Query(k.release, k.pkg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var s buildSet // often empty
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		if s == nil {
			s = buildSet{}
		}
		s.add(kind, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	m.published[k] = s
	return s, nil
}
