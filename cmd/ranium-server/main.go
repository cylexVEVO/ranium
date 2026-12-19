// Command ranium-server runs the Ranium management server and web console.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"ranium/internal/server"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	listen := flag.String("listen", env("RANIUM_LISTEN", ":8080"), "listen address")
	dataDir := flag.String("data", env("RANIUM_DATA", "./data"), "data directory (SQLite database)")
	agentsDir := flag.String("agents-dir", env("RANIUM_AGENTS_DIR", "./dist"), "directory containing ranium-agent-<os>-<arch> binaries served to installers")
	publicURL := flag.String("public-url", env("RANIUM_PUBLIC_URL", ""), "externally reachable URL used in install commands (default: derived from request)")
	tlsCert := flag.String("tls-cert", env("RANIUM_TLS_CERT", ""), "TLS certificate file")
	tlsKey := flag.String("tls-key", env("RANIUM_TLS_KEY", ""), "TLS key file")
	adminPW := flag.String("admin-password", env("RANIUM_ADMIN_PASSWORD", ""), "set the admin password at startup")
	interval := flag.Duration("checkin-interval", 30*time.Second, "agent metrics check-in interval")
	retention := flag.Duration("metric-retention", 7*24*time.Hour, "how long to keep metric history")
	secure := flag.Bool("secure-cookies", os.Getenv("RANIUM_SECURE_COOKIES") == "1", "mark session cookies Secure (set when behind a TLS-terminating proxy)")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	st, err := server.OpenStore(filepath.Join(*dataDir, "ranium.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()

	srv, err := server.New(st, server.Options{
		PublicURL: *publicURL, AgentsDir: *agentsDir, CheckinInterval: *interval,
		MetricRetention: *retention, AdminPassword: *adminPW, SecureCookies: *secure,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.RunHousekeeping(ctx)

	hs := &http.Server{Addr: *listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Printf("ranium-server listening on %s (data: %s, agents: %s)", *listen, *dataDir, *agentsDir)
	if *tlsCert != "" {
		err = hs.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = hs.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
