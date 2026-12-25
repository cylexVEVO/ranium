package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"ranium/internal/agent/hardening"
	"ranium/internal/proto"
)

const (
	hardeningEvery = time.Hour
	hardeningRetry = 5 * time.Minute
)

func (a *Agent) hardeningLoop(ctx context.Context) error {
	// Leave the first seconds after a start to the check-in and the scan.
	wait := 15 * time.Second
	for {
		if !sleep(ctx, wait) {
			return ctx.Err()
		}
		wait = hardeningEvery
		if err := a.checkHardening(ctx, io.Discard); errors.Is(err, errUnauthorized) {
			return err
		} else if err != nil && ctx.Err() == nil {
			log.Printf("configuration checks: %v", err)
			wait = hardeningRetry
		}
	}
}

// checkHardening runs the configuration checks and sends the results. It only
// reads: nothing on the endpoint is changed.
func (a *Agent) checkHardening(ctx context.Context, out io.Writer) error {
	a.hardenMu.Lock()
	defer a.hardenMu.Unlock()
	fmt.Fprintln(out, "Checking the configuration...")
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	results := hardening.Run(cctx, hardening.Options{ServerURL: a.cfg.ServerURL, InsecureTLS: a.cfg.InsecureTLS})
	cancel()
	for _, r := range results {
		def, _ := proto.CheckByID(r.ID)
		label := map[string]string{proto.CheckPass: "ok", proto.CheckFail: "PROBLEM", proto.CheckNA: "not applicable", proto.CheckUnknown: "couldn't check"}[r.Status]
		fmt.Fprintf(out, "%s: %s", def.Name, label)
		if r.Detail != "" {
			fmt.Fprintf(out, " (%s)", r.Detail)
		}
		fmt.Fprintln(out)
		for _, e := range r.Evidence {
			fmt.Fprintf(out, "  %s\n", e)
		}
		if r.More > 0 {
			fmt.Fprintf(out, "  and %d more\n", r.More)
		}
	}
	return a.do(ctx, "POST", "/api/agent/hardening", proto.HardeningReport{CheckedAt: time.Now().Unix(), Results: results}, nil)
}
