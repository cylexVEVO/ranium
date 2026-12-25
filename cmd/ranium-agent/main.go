// Command ranium-agent runs on managed endpoints, reporting stats and applying patches.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/kardianos/service"

	"ranium/internal/agent"
)

const usage = `ranium-agent %s

Usage:
  ranium-agent install --server URL --enroll-token TOKEN [--insecure] [--config PATH]
      Write the agent config and install + start the system service
      (systemd, OpenRC or Windows Service).
  ranium-agent uninstall [--config PATH]   Stop and remove the service
  ranium-agent run [--config PATH]         Run in the foreground
  ranium-agent scan                        Print available updates and exit
  ranium-agent version
`

type program struct {
	cfg    *agent.Config
	cancel context.CancelFunc
	done   chan struct{}
}

func (p *program) Start(service.Service) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	agent.AllowSlowStop()
	go func() {
		defer close(p.done)
		a := agent.New(p.cfg)
		a.Service = true
		_ = a.Run(ctx)
	}()
	return nil
}

func (p *program) Stop(service.Service) error {
	p.cancel()
	<-p.done
	return nil
}

func svcConfig(cfgPath string) *service.Config {
	return &service.Config{
		Name:        "ranium-agent",
		DisplayName: "Ranium Agent",
		Description: "Ranium endpoint monitoring and patch management agent",
		Arguments:   []string{"run", "--config", cfgPath},
		Option: service.KeyValue{
			"Restart":          "always",
			"OnFailure":        "restart",
			"DelayedAutoStart": true,
		},
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usage, agent.Version)
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	server := fs.String("server", "", "server URL, e.g. https://ranium.example.com")
	token := fs.String("enroll-token", "", "enrollment token from the server's Settings page")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
	scanMins := fs.Int("scan-interval", 240, "minutes between automatic update scans")
	_ = fs.Parse(os.Args[2:])

	switch cmd {
	case "version", "--version", "-v":
		fmt.Println(agent.Version)

	case "install":
		if *server == "" || *token == "" {
			log.Fatal("install requires --server and --enroll-token")
		}
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			cfg = agent.NewConfig(*cfgPath)
		}
		if cfg.ServerURL != *server || cfg.EnrollToken != *token {
			cfg.EndpointID, cfg.Token = "", "" // force (re-)enrollment
		}
		cfg.ServerURL, cfg.EnrollToken, cfg.InsecureTLS, cfg.ScanIntervalMinutes = *server, *token, *insecure, *scanMins
		if err := cfg.Save(); err != nil {
			log.Fatalf("write config: %v", err)
		}
		s := mustService(&program{cfg: cfg}, *cfgPath)
		fmt.Println("Stopping the agent if it is running; an installation in progress finishes first.")
		_ = s.Stop()
		_ = s.Uninstall()
		agent.AllowSlowStop()
		if err := s.Install(); err != nil {
			log.Fatalf("install service: %v", err)
		}
		if err := s.Start(); err != nil {
			log.Fatalf("start service: %v", err)
		}
		fmt.Printf("ranium-agent installed and started (config: %s, service: %s)\n", *cfgPath, s.Platform())

	case "uninstall":
		s := mustService(&program{}, *cfgPath)
		_ = s.Stop()
		if err := s.Uninstall(); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
		agent.RemoveSlowStop()
		fmt.Println("ranium-agent service removed. Config left at", *cfgPath)

	case "run":
		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			if *server == "" || *token == "" {
				log.Fatalf("load config %s: %v (or pass --server and --enroll-token)", *cfgPath, err)
			}
			cfg = agent.NewConfig(*cfgPath)
		}
		if *server != "" {
			cfg.ServerURL = *server
		}
		if *token != "" {
			cfg.EnrollToken = *token
		}
		if *insecure {
			cfg.InsecureTLS = true
		}
		if cfg.ScanIntervalMinutes == 0 {
			cfg.ScanIntervalMinutes = *scanMins
		}
		if cfg.MachineID == "" {
			_ = cfg.Save()
		}
		prg := &program{cfg: cfg}
		if !service.Interactive() {
			s := mustService(prg, *cfgPath)
			if err := s.Run(); err != nil {
				log.Fatal(err)
			}
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		_ = agent.New(cfg).Run(ctx)

	case "scan":
		ups, pm, err := agent.ScanOnce(context.Background(), os.Stderr)
		if err != nil {
			log.Fatalf("%s scan failed: %v", pm, err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(ups)
		fmt.Fprintf(os.Stderr, "%d update(s) available via %s\n", len(ups), pm)

	default:
		fmt.Printf(usage, agent.Version)
		os.Exit(2)
	}
}

func mustService(p *program, cfgPath string) service.Service {
	s, err := service.New(p, svcConfig(cfgPath))
	if err != nil {
		log.Fatal(err)
	}
	return s
}
