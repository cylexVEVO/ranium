//go:build !windows

package agent

import (
	"log"
	"os"
	"syscall"
)

// restartSelf replaces the process image with the (new) binary on disk. The
// PID stays the same, so systemd, OpenRC and foreground runs all carry on
// with the new version without involving the service manager.
func (a *Agent) restartSelf() {
	a.pkgMu.Lock() // let a running package operation finish first
	defer a.pkgMu.Unlock()
	exe, err := executable()
	if err != nil {
		log.Printf("restart after update: %v", err)
		return
	}
	log.Printf("restarting into the updated agent binary")
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
		log.Printf("restart after update failed: %v (restart the agent to use the new version)", err)
	}
}
