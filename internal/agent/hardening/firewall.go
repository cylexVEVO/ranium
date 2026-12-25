//go:build !windows

package hardening

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

// fwChain is a chain reduced to what applies to every packet: rules with a
// condition are left out.
type fwChain struct {
	input  bool     // sees all incoming packets
	drops  bool     // policy
	always []string // "drop", "accept", "return" or "jump NAME", in order
}

type fwTable struct {
	family string // ip, ip6 or inet
	chains map[string]*fwChain
}

// blocks reports whether packets that no conditional rule accepts are dropped.
func (t fwTable) blocks() bool {
	for name, c := range t.chains {
		if c.input && (t.ends(name, 0) == "drop" || c.drops && t.ends(name, 0) == "") {
			return true
		}
	}
	return false
}

func (t fwTable) ends(name string, depth int) string {
	c := t.chains[name]
	if c == nil || depth > 16 {
		return ""
	}
	for _, r := range c.always {
		switch {
		case r == "return":
			return ""
		case strings.HasPrefix(r, "jump "):
			if v := t.ends(r[5:], depth+1); v != "" {
				return v
			}
		default:
			return r
		}
	}
	return ""
}

var (
	nftNoise  = regexp.MustCompile(`counter( packets \d+ bytes \d+)?|log( (prefix "[^"]*"|level \w+|flags [\w ,]+|group \d+))*|comment "[^"]*"`)
	nftPolicy = regexp.MustCompile(`\bpolicy (\w+)`)
	iptNoise  = regexp.MustCompile(`-m comment|--comment ("[^"]*"|\S+)`)
)

// parseNft reads the output of "nft list ruleset".
func parseNft(text string) (tables []fwTable) {
	var c *fwChain
	for _, line := range lines(text) {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "table ") && len(f) >= 3:
			tables = append(tables, fwTable{f[1], map[string]*fwChain{}})
			c = nil
		case strings.HasPrefix(line, "\tchain ") && len(f) >= 2 && len(tables) > 0:
			c = &fwChain{}
			tables[len(tables)-1].chains[f[1]] = c
		case line == "\t}":
			c = nil
		case c != nil && strings.HasPrefix(line, "\t\ttype "):
			c.input = strings.Contains(line, "type filter hook input ")
			m := nftPolicy.FindStringSubmatch(line)
			c.drops = m != nil && m[1] == "drop"
		case c != nil && strings.HasPrefix(line, "\t\t"):
			f = strings.Fields(nftNoise.ReplaceAllString(line, ""))
			if len(f) > 0 {
				c.add(f[0], f[1:])
			}
		}
	}
	return tables
}

func (c *fwChain) add(verdict string, args []string) {
	switch strings.ToLower(verdict) {
	case "drop", "reject":
		c.always = append(c.always, "drop")
	case "accept", "return":
		c.always = append(c.always, strings.ToLower(verdict))
	case "jump", "goto":
		if len(args) > 0 {
			c.always = append(c.always, "jump "+args[0])
		}
	}
}

// parseIptables reads the output of "iptables -S".
func parseIptables(family, text string) fwTable {
	t := fwTable{family, map[string]*fwChain{}}
	chain := func(name string) *fwChain {
		if t.chains[name] == nil {
			t.chains[name] = &fwChain{}
		}
		return t.chains[name]
	}
	for _, line := range lines(text) {
		f := strings.Fields(iptNoise.ReplaceAllString(line, ""))
		if len(f) < 3 {
			continue
		}
		switch c := chain(f[1]); {
		case f[0] == "-P":
			c.input, c.drops = f[1] == "INPUT", f[2] == "DROP"
		case f[0] == "-A" && len(f) >= 4 && (f[2] == "-j" || f[2] == "-g"):
			switch f[3] {
			case "DROP", "REJECT", "ACCEPT", "RETURN":
				c.add(f[3], nil)
			case "LOG", "NFLOG", "MARK", "CONNMARK":
			default:
				c.add("jump", f[3:4])
			}
		}
	}
	return t
}

func (l *linux) firewall(ctx context.Context) ([]string, error) {
	families := []string{"ip"}
	if l.publicIPv6() {
		families = append(families, "ip6")
	}
	covered := map[string]bool{}
	out, nftErr := l.run(ctx, "nft", "list", "ruleset")
	if nftErr == nil {
		for _, t := range parseNft(out) {
			if t.blocks() {
				covered["ip"] = covered["ip"] || t.family != "ip6"
				covered["ip6"] = covered["ip6"] || t.family != "ip"
			}
		}
	}
	installed := !errors.Is(nftErr, errNotInstalled)
	for _, family := range families {
		if covered[family] {
			continue
		}
		cmd := map[string]string{"ip": "iptables", "ip6": "ip6tables"}[family]
		var out string
		var err error
		if nftErr == nil {
			// nft shows everything except tables made with iptables-legacy.
			// Only look for those if there are any: listing them would load
			// their kernel modules.
			if names, _ := l.read("/proc/net/" + strings.Replace(cmd, "tables", "_tables", 1) + "_names"); strings.TrimSpace(names) == "" {
				continue
			}
			if out, err = l.run(ctx, cmd+"-legacy", "-S"); errors.Is(err, errNotInstalled) {
				out, err = l.run(ctx, cmd, "-S")
			}
		} else {
			out, err = l.run(ctx, cmd, "-S")
		}
		if errors.Is(err, errNotInstalled) {
			continue
		}
		installed = true
		if err != nil {
			return nil, err
		}
		covered[family] = parseIptables(family, out).blocks()
	}
	if !installed {
		return []string{"Neither nftables nor iptables is installed"}, nil
	}
	var found []string
	for _, family := range families {
		if !covered[family] {
			if nftErr != nil && !errors.Is(nftErr, errNotInstalled) {
				return nil, nftErr // there may be nftables rules that can't be seen
			}
			found = append(found, "Incoming "+map[string]string{"ip": "IPv4", "ip6": "IPv6"}[family]+" connections are allowed by default")
		}
	}
	return found, nil
}

// publicIPv6 reports whether the machine has a globally routed IPv6 address.
func (l *linux) publicIPv6() bool {
	text, _ := l.read("/proc/net/if_inet6")
	for _, line := range lines(text) {
		if f := strings.Fields(line); len(f) >= 4 && f[3] == "00" && (f[0][0] == '2' || f[0][0] == '3') {
			return true
		}
	}
	return false
}
