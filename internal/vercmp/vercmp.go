// Package vercmp orders package versions the way dpkg, rpm and apk do.
//
// Each function returns a negative number, zero or a positive number when a
// is older than, equal to or newer than b.
package vercmp

import (
	"cmp"
	"regexp"
	"strings"
)

func digit(c byte) bool { return '0' <= c && c <= '9' }
func alpha(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// numbers compares two strings of digits of any length.
func numbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// digits returns the length of the run of digits at the start of s.
func digits(s string) int {
	n := 0
	for n < len(s) && digit(s[n]) {
		n++
	}
	return n
}

// splitEpoch splits "epoch:rest". Without a numeric epoch it is empty, which
// counts as 0.
func splitEpoch(v string) (epoch, rest string) {
	if n := digits(v); n > 0 && n < len(v) && v[n] == ':' {
		return v[:n], v[n+1:]
	}
	return "", v
}

// splitRevision splits "version-revision" at the last hyphen.
func splitRevision(v string) (version, revision string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

var patchRe = regexp.MustCompile(`_p(\d)`)

var repackRe = regexp.MustCompile(`[+~.-](dfsg|ds|repack)[\d.+~]*$`)

// Upstream returns the version of the software itself, without the epoch, the
// revision and marks such as "+dfsg" that packagers add. It can be compared
// across distributions.
func Upstream(v string) string {
	_, v = splitEpoch(v)
	v, _ = splitRevision(v)
	if _, really, ok := strings.Cut(v, "+really"); ok {
		v = really // 1.3.dfsg+really1.3.1 undoes an upgrade without an epoch
	}
	v = patchRe.ReplaceAllString(v, "p$1")                             // Alpine: 9.9_p2 for 9.9p2
	return strings.TrimSuffix(repackRe.ReplaceAllString(v, ""), "esr") // Debian: 128.3.0esr
}

// --- dpkg -------------------------------------------------------------------

// Deb compares Debian versions, [epoch:]upstream[-revision], as described in
// Debian Policy 5.6.12 and deb-version(7).
func Deb(a, b string) int {
	ea, a := splitEpoch(a)
	eb, b := splitEpoch(b)
	va, ra := splitRevision(a)
	vb, rb := splitRevision(b)
	return cmp.Or(numbers(ea, eb), debPart(va, vb), debPart(ra, rb))
}

// debOrder ranks a character in a non-digit part: a tilde sorts before even
// the end of the part, letters before everything else.
func debOrder(s string) int {
	switch {
	case s == "" || digit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case alpha(s[0]):
		return int(s[0])
	}
	return int(s[0]) + 256
}

func debPart(a, b string) int {
	for a != "" || b != "" {
		for a != "" && !digit(a[0]) || b != "" && !digit(b[0]) {
			if d := debOrder(a) - debOrder(b); d != 0 {
				return d
			}
			// Equal ranks other than 0 are the same character, and 0 on both
			// sides would have ended the loop.
			a, b = a[1:], b[1:]
		}
		na, nb := digits(a), digits(b)
		if d := numbers(a[:na], b[:nb]); d != 0 {
			return d
		}
		a, b = a[na:], b[nb:]
	}
	return 0
}

// --- rpm --------------------------------------------------------------------

// RPM compares [epoch:]version[-release] as described in rpm-version(7).
func RPM(a, b string) int {
	ea, a := splitEpoch(a)
	eb, b := splitEpoch(b)
	va, ra := splitRevision(a)
	vb, rb := splitRevision(b)
	return cmp.Or(numbers(ea, eb), rpmPart(va, vb), rpmPart(ra, rb))
}

// rpmPart is rpmvercmp. Runs of digits and runs of letters are compared one
// after the other; anything between them only separates. A tilde sorts before
// the end of the string, a caret after the end but before anything else.
func rpmPart(a, b string) int {
	separator := func(r rune) bool {
		return r > 0x7f || !digit(byte(r)) && !alpha(byte(r)) && r != '~' && r != '^'
	}
	for {
		a, b = strings.TrimLeftFunc(a, separator), strings.TrimLeftFunc(b, separator)
		ta, tb := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if ta != tb {
			if ta {
				return -1
			}
			return 1
		}
		if ta {
			a, b = a[1:], b[1:]
			continue
		}
		ca, cb := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ca && cb {
			a, b = a[1:], b[1:]
			continue
		}
		switch {
		case a == "" && b == "":
			return 0
		case a == "":
			return -1
		case b == "":
			return 1
		case ca:
			return -1
		case cb:
			return 1
		}
		if digit(a[0]) != digit(b[0]) { // numbers are newer than letters
			if digit(a[0]) {
				return 1
			}
			return -1
		}
		if digit(a[0]) {
			na, nb := digits(a), digits(b)
			if d := numbers(a[:na], b[:nb]); d != 0 {
				return d
			}
			a, b = a[na:], b[nb:]
			continue
		}
		na, nb := letters(a), letters(b)
		if d := strings.Compare(a[:na], b[:nb]); d != 0 {
			return d
		}
		a, b = a[na:], b[nb:]
	}
}

func letters(s string) int {
	n := 0
	for n < len(s) && alpha(s[n]) {
		n++
	}
	return n
}

// --- apk --------------------------------------------------------------------

// The parts of an apk version, in the order they may appear.
const (
	apkFirst   = iota // the first number
	apkNumber         // .number
	apkLetter         // one lower-case letter
	apkSuffix         // _alpha, _p, ...
	apkSuffixN        // the number following a suffix
	apkHash           // ~commit
	apkRev            // -rN
	apkEnd
	apkInvalid
)

// Suffixes by age. Those below 0 mark a pre-release.
var apkSuffixes = map[string]int{
	"alpha": -4, "beta": -3, "pre": -2, "rc": -1,
	"cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5,
}

type apkToken struct {
	kind   int
	text   string
	suffix int
}

// next returns the token at the start of s and what follows it.
func (t apkToken) next(s string) (apkToken, string) {
	bad := apkToken{kind: apkInvalid}
	number := func(kind int, s string) (apkToken, string) {
		n := digits(s)
		if n == 0 {
			return bad, ""
		}
		return apkToken{kind: kind, text: s[:n]}, s[n:]
	}
	if s == "" {
		return apkToken{kind: apkEnd}, ""
	}
	switch c := s[0]; {
	case 'a' <= c && c <= 'z':
		if t.kind > apkNumber {
			return bad, ""
		}
		return apkToken{kind: apkLetter, text: s[:1]}, s[1:]
	case c == '.':
		if t.kind > apkNumber {
			return bad, ""
		}
		return number(apkNumber, s[1:])
	case digit(c) && t.kind == apkSuffix:
		return number(apkSuffixN, s)
	case c == '_':
		if t.kind > apkSuffixN {
			return bad, ""
		}
		n := letters(s[1:])
		order, ok := apkSuffixes[s[1:1+n]]
		if !ok {
			return bad, ""
		}
		return apkToken{kind: apkSuffix, suffix: order}, s[1+n:]
	case c == '~':
		n := 1
		for n < len(s) && (digit(s[n]) || 'a' <= s[n] && s[n] <= 'f') {
			n++
		}
		if t.kind >= apkHash || n == 1 {
			return bad, ""
		}
		return apkToken{kind: apkHash, text: s[1:n]}, s[n:]
	case strings.HasPrefix(s, "-r"):
		if t.kind >= apkRev {
			return bad, ""
		}
		return number(apkRev, s[2:])
	}
	return bad, ""
}

func (t apkToken) compare(o apkToken) int {
	switch t.kind {
	case apkNumber:
		// With a leading zero, digits compare like a decimal fraction.
		if t.text[0] == '0' || o.text[0] == '0' {
			return strings.Compare(t.text, o.text)
		}
		return numbers(t.text, o.text)
	case apkFirst, apkSuffixN, apkRev:
		return numbers(t.text, o.text)
	case apkSuffix:
		return cmp.Compare(t.suffix, o.suffix)
	}
	return strings.Compare(t.text, o.text)
}

// APK compares Alpine versions, number{.number}{letter}{_suffix{number}}
// {~hash}{-rN}, as described in apk-package(5) and implemented by apk-tools.
func APK(a, b string) int {
	first := func(s string) (apkToken, string) {
		n := digits(s)
		if n == 0 {
			return apkToken{kind: apkInvalid}, ""
		}
		return apkToken{kind: apkFirst, text: s[:n]}, s[n:]
	}
	ta, a := first(a)
	tb, b := first(b)
	for ta.kind == tb.kind && ta.kind < apkEnd {
		if d := ta.compare(tb); d != 0 {
			return d
		}
		ta, a = ta.next(a)
		tb, b = tb.next(b)
	}
	// The longer version is newer, unless it goes on with a pre-release.
	switch {
	case ta.kind == tb.kind:
		return 0
	case ta.kind == apkSuffix && ta.suffix < 0:
		return -1
	case tb.kind == apkSuffix && tb.suffix < 0:
		return 1
	}
	return cmp.Compare(tb.kind, ta.kind)
}
