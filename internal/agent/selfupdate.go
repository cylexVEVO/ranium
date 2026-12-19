package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"ranium/internal/proto"
)

const maxAgentBinary = 256 << 20

var (
	selfHashOnce sync.Once
	selfHash     string
)

// executable returns the resolved path of the running agent binary.
func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// SelfSHA256 hashes the running binary once; the server compares it with the
// binary it serves to decide whether this agent is out of date.
func SelfSHA256() string {
	selfHashOnce.Do(func() {
		exe, err := executable()
		if err != nil {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			selfHash = hex.EncodeToString(h.Sum(nil))
		}
	})
	return selfHash
}

// cleanupOldBinary removes the copy left behind by a Windows self-update.
func cleanupOldBinary() {
	if exe, err := executable(); err == nil {
		_ = os.Remove(exe + ".old")
	}
}

// selfUpdate downloads the agent binary named in p from the server, checks
// its SHA-256 and that it runs, and swaps it in for the running binary. The
// new version takes over when the service restarts.
func (a *Agent) selfUpdate(ctx context.Context, p proto.UpdateAgentParams, out io.Writer) error {
	if !agentFileOK(p.File) || len(p.SHA256) != 64 {
		return fmt.Errorf("invalid update parameters")
	}
	want := strings.ToLower(p.SHA256)
	if want == SelfSHA256() {
		fmt.Fprintln(out, "This agent already runs that build; nothing to do.")
		return errAlreadyCurrent
	}
	exe, err := executable()
	if err != nil {
		return fmt.Errorf("locate running binary: %w", err)
	}
	url := strings.TrimRight(a.cfg.ServerURL, "/") + "/download/" + p.File
	fmt.Fprintf(out, "Downloading %s\n", url)

	dctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ranium-agent/"+Version)
	client := *a.http
	client.Timeout = 0 // bounded by dctx instead
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: server returned %s", resp.Status)
	}

	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmp)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxAgentBinary+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n > maxAgentBinary {
		return fmt.Errorf("download: binary larger than %d bytes", maxAgentBinary)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch: got %s, expected %s", got, want)
	}
	fmt.Fprintf(out, "Downloaded %d bytes, SHA-256 verified.\n", n)

	// Make sure the new binary starts on this machine before replacing anything.
	vctx, vcancel := context.WithTimeout(ctx, 20*time.Second)
	defer vcancel()
	ver, err := exec.CommandContext(vctx, tmp, "version").Output()
	if err != nil {
		return fmt.Errorf("new binary does not run: %w", err)
	}
	newVer := strings.TrimSpace(string(ver))
	fmt.Fprintf(out, "New binary reports version %s (running: %s).\n", newVer, Version)

	if runtime.GOOS == "windows" {
		// A running .exe cannot be overwritten, but it can be renamed.
		old := exe + ".old"
		_ = os.Remove(old)
		if err := os.Rename(exe, old); err != nil {
			return fmt.Errorf("move running binary aside: %w", err)
		}
		if err := os.Rename(tmp, exe); err != nil {
			_ = os.Rename(old, exe)
			return fmt.Errorf("install new binary: %w", err)
		}
	} else if err := os.Rename(tmp, exe); err != nil {
		return fmt.Errorf("install new binary: %w", err)
	}
	keep = true
	fmt.Fprintf(out, "Installed %s.\n", exe)
	return nil
}

var errAlreadyCurrent = errors.New("already current")

func agentFileOK(name string) bool {
	switch name {
	case "ranium-agent-linux-amd64", "ranium-agent-linux-arm64", "ranium-agent-windows-amd64.exe", "ranium-agent-windows-arm64.exe":
		return true
	}
	return false
}
