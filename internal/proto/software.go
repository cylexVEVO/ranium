package proto

import "strings"

// Kinds of installed software, which also say how versions are ordered.
const (
	SoftwareDeb     = "deb"
	SoftwareRPM     = "rpm"
	SoftwareAPK     = "apk"
	SoftwareWindows = "windows"
)

// Limits on a software report. The agent keeps to them and the server
// enforces them.
const (
	MaxSoftwareItems = 20000
	MaxSoftwareField = 256 // bytes per string
)

// Software is one installed package or program.
type Software struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"` // as the package manager compares it, with any epoch
	Arch    string `json:"arch,omitempty"`
	// The source package it was built from. Distributions publish most
	// advisories against source packages.
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Publisher     string `json:"publisher,omitempty"`
	Module        string `json:"module,omitempty"` // rpm module stream, e.g. nodejs:18
}

// SoftwareReport is everything installed on an endpoint.
type SoftwareReport struct {
	Hash            string     `json:"hash"`
	Kind            string     `json:"kind"`
	Platform        string     `json:"platform"` // as in SystemInfo, at the time of collection
	PlatformVersion string     `json:"platform_version"`
	CollectedAt     int64      `json:"collected_at"`
	Truncated       bool       `json:"truncated,omitempty"` // over MaxSoftwareItems
	Items           []Software `json:"items"`
}

// SoftwareStatus tells the server what the agent's latest collection was, so
// the full report is only sent when the server's copy differs.
type SoftwareStatus struct {
	Hash        string `json:"hash"`
	CollectedAt int64  `json:"collected_at"`
}

// CleanField makes s valid UTF-8 without control characters and at most
// MaxSoftwareField bytes long.
func CleanField(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "")))
	if len(s) > MaxSoftwareField {
		s = strings.TrimSpace(strings.ToValidUTF8(s[:MaxSoftwareField], ""))
	}
	return s
}
