package proto

import (
	"regexp"
	"strings"
)

// PatchPolicyVersion is what an agent reports in SystemInfo.PatchPolicy when it
// enforces PatchParams.Policy itself. Agents from before it report nothing.
const PatchPolicyVersion = 1

// PatchPolicy carries the patch rules covering an endpoint, for the agent to
// enforce against what the package manager is really about to do: updates may
// have been published since the server looked, and dependencies can pull in
// packages nobody selected.
//
// A job with a policy has Mode "selected" and lists the allowed updates, which
// is the safest thing to do for an agent that ignores this field.
type PatchPolicy struct {
	Mode    string       `json:"mode"`              // the mode that was asked for
	Exclude []string     `json:"exclude,omitempty"` // patterns never to install or upgrade
	Hold    []HoldPolicy `json:"hold,omitempty"`
	// Allowed maps updates matched by Hold that may be installed anyway (old
	// enough, or approved) to the version that was judged.
	Allowed map[string]string `json:"allowed,omitempty"`
}

// HoldPolicy holds back matching updates, unless PatchPolicy.Allowed lists them.
type HoldPolicy struct {
	Pattern        string `json:"pattern"`
	SecurityExempt bool   `json:"security_exempt,omitempty"`
}

// Excludes reports whether a package may not be touched at all.
func (p *PatchPolicy) Excludes(name string) bool {
	for _, pat := range p.Exclude {
		if MatchPattern(pat, name) {
			return true
		}
	}
	return false
}

// Blocks returns why an update may not be installed, or "".
func (p *PatchPolicy) Blocks(u Update) string {
	if p.Excludes(u.ID) {
		return "excluded by a patch rule"
	}
	for _, h := range p.Hold {
		if (h.SecurityExempt && u.Security) || !MatchPattern(h.Pattern, u.ID) {
			continue
		}
		v, ok := p.Allowed[u.ID]
		if !ok {
			return "held by a patch rule"
		}
		if v != u.NewVersion {
			return "held by a patch rule: version " + u.NewVersion + " is newer than " + v + ", the one that was allowed"
		}
	}
	return ""
}

// Patterns end up on package manager command lines and in apt preferences, so
// they are package names in which * may stand for any text and nothing else.
var patternRe = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9.+_*-]{0,99}$`)

// ValidPattern reports whether s is acceptable as a rule's package pattern.
func ValidPattern(s string) bool { return patternRe.MatchString(s) && !strings.Contains(s, "**") }

// MatchPattern matches a whole name, ignoring case. * matches any text.
func MatchPattern(pattern, name string) bool {
	pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(name, p)
		if i < 0 {
			return false
		}
		name = name[i+len(p):]
	}
	return strings.HasSuffix(name, last)
}
