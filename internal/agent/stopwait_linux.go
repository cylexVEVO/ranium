package agent

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

// Stopping the service must not interrupt a package installation. Run waits
// for it, but the service manager has to allow that: systemd signals every
// process of a service, including the package manager, and gives it 90 seconds;
// OpenRC gives the agent 5. These overrides change both. They are written when
// the service starts as well as on install, so agents that update themselves
// get them too.

type stopOverride struct{ path, content string }

var (
	systemdOverride = stopOverride{"/etc/systemd/system/ranium-agent.service.d/10-ranium-stop.conf",
		`# Written by ranium-agent: let a running package installation finish.
[Service]
KillMode=mixed
TimeoutStopSec=30min
`}
	openrcOverride = stopOverride{"/etc/conf.d/ranium-agent",
		`# Written by ranium-agent: let a running package installation finish.
retry="TERM/1800/KILL/5"
`}
)

// write reports whether it changed the file. An existing file is replaced only
// if replace is set.
func (o stopOverride) write(replace bool) (bool, error) {
	old, err := os.ReadFile(o.path)
	if err == nil && (string(old) == o.content || !replace) {
		return false, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(o.path), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(o.path, []byte(o.content), 0o644)
}

func (o stopOverride) remove() {
	if b, err := os.ReadFile(o.path); err == nil && string(b) == o.content {
		_ = os.Remove(o.path)
	}
}

// AllowSlowStop tells the service manager to wait for the agent when stopping.
func AllowSlowStop() {
	var err error
	switch {
	case isDir("/run/systemd/system"):
		var changed bool
		if changed, err = systemdOverride.write(true); changed && err == nil {
			err = exec.Command("systemctl", "daemon-reload").Run()
		}
	case hasBin("openrc-run"):
		// conf.d is the administrator's; it applies from the next start.
		_, err = openrcOverride.write(false)
	}
	if err != nil {
		log.Printf("warning: stopping the service may interrupt a package installation: %v", err)
	}
}

// RemoveSlowStop undoes AllowSlowStop, on uninstall.
func RemoveSlowStop() {
	systemdOverride.remove()
	_ = os.Remove(filepath.Dir(systemdOverride.path)) // only if empty
	openrcOverride.remove()
}
