// Command ranium-server runs the Ranium management server and web console.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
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
	proxies := flag.String("trusted-proxies", env("RANIUM_TRUSTED_PROXIES", ""), "comma-separated addresses or CIDR ranges of reverse proxies whose X-Forwarded-For header is used for login rate limiting")
	updateRepo := flag.String("update-repo", env("RANIUM_UPDATE_REPO", server.DefaultUpdateRepo), "GitHub repository to check for new releases, or \"off\"")
	advisoryURL := flag.String("advisory-url", env("RANIUM_ADVISORY_URL", server.DefaultAdvisoryURL), "where to download security advisories once they are turned on in Settings: OSV.dev's export or a mirror of it")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(server.Version)
		return
	}

	trusted, err := server.ParseProxies(*proxies)
	if err != nil {
		log.Fatal(err)
	}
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
		MetricRetention: *retention, AdminPassword: *adminPW, SecureCookies: *secure, TrustedProxies: trusted,
		DataDir: *dataDir, UpdateRepo: *updateRepo, UpdaterDir: os.Getenv("RANIUM_UPDATER_DIR"), // set by install.sh
		AdvisoryURL: *advisoryURL,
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
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("ranium-server %s listening on %s (data: %s, agents: %s)", server.Version, *listen, *dataDir, *agentsDir)
	// Serving fails at once if the certificate is unusable, so wait a moment
	// before reporting that this version works.
	time.AfterFunc(2*time.Second, srv.Ready)
	if *tlsCert != "" {
		err = hs.ServeTLS(ln, *tlsCert, *tlsKey)
	} else {
		err = hs.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
