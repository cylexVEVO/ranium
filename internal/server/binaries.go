package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// agentBinary describes one file in the agents directory.
type agentBinary struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	mod    time.Time
}

// binaryCache hashes agent binaries once per (size, mtime), so upgrading the
// files in --agents-dir is picked up without a restart.
type binaryCache struct {
	mu sync.Mutex
	m  map[string]agentBinary
}

func (s *Server) agentBinaries() map[string]agentBinary {
	out := map[string]agentBinary{}
	entries, _ := os.ReadDir(s.opt.AgentsDir)
	s.bins.mu.Lock()
	defer s.bins.mu.Unlock()
	if s.bins.m == nil {
		s.bins.m = map[string]agentBinary{}
	}
	for _, e := range entries {
		if !agentFileRe.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		b, ok := s.bins.m[e.Name()]
		if !ok || b.Size != fi.Size() || !b.mod.Equal(fi.ModTime()) {
			sum, err := hashFile(filepath.Join(s.opt.AgentsDir, e.Name()))
			if err != nil {
				continue
			}
			b = agentBinary{Name: e.Name(), SHA256: sum, Size: fi.Size(), mod: fi.ModTime()}
			s.bins.m[e.Name()] = b
		}
		out[e.Name()] = b
	}
	return out
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// agentFileFor names the binary an endpoint should run.
func agentFileFor(e *Endpoint) string {
	name := "ranium-agent-" + e.Info.OS + "-" + e.Info.Arch
	if e.Info.OS == "windows" {
		name += ".exe"
	}
	if !agentFileRe.MatchString(name) {
		return ""
	}
	return name
}

// markAgentUpdates sets AgentUpdate on endpoints whose agent binary differs
// from the one the server would install. Agents too old to report their
// hash count as out of date.
func (s *Server) markAgentUpdates(eps ...*Endpoint) {
	bins := s.agentBinaries()
	for _, e := range eps {
		if b, ok := bins[agentFileFor(e)]; ok {
			e.AgentUpdate = e.Info.AgentSHA256 != b.SHA256
		}
	}
}
