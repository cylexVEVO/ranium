package agent

import (
	"log"
	"os"
)

// restartSelf exits so the Service Control Manager restarts the service with
// the new binary: the service is configured to restart on failure after 1s,
// and exiting without reporting "stopped" counts as a failure.
func (a *Agent) restartSelf() {
	a.pkgMu.Lock() // let a running package operation finish first
	log.Printf("exiting so the service restarts with the updated agent binary")
	os.Exit(1)
}
