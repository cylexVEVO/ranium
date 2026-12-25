package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"ranium/internal/proto"
)

// Version is set at build time with -ldflags "-X ranium/internal/agent.Version=...".
var Version = "dev"

type Config struct {
	ServerURL   string `json:"server_url"`
	EnrollToken string `json:"enroll_token"`
	MachineID   string `json:"machine_id"`
	EndpointID  string `json:"endpoint_id,omitempty"`
	Token       string `json:"token,omitempty"`
	InsecureTLS bool   `json:"insecure_tls,omitempty"`
	// ScanIntervalMinutes controls how often available updates are re-scanned.
	ScanIntervalMinutes int `json:"scan_interval_minutes,omitempty"`

	// The key pair that credentials of devices are sealed to (relay.go).
	RelayPublic  string `json:"relay_public,omitempty"`
	RelayPrivate string `json:"relay_private,omitempty"`

	path string
}

// newRelayKey makes and saves the relay's key pair.
func (c *Config) newRelayKey() (err error) {
	if c.RelayPublic, c.RelayPrivate, err = proto.NewRelayKey(); err != nil || c.path == "" {
		return err
	}
	return c.Save()
}

func DefaultConfigPath() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "Ranium", "agent.json")
	}
	return "/etc/ranium/agent.json"
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{path: path}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	return c, nil
}

func NewConfig(path string) *Config { return &Config{path: path} }

func (c *Config) Path() string { return c.path }

// Save writes the config with owner-only permissions (it holds the agent token).
func (c *Config) Save() error {
	if c.MachineID == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		c.MachineID = hex.EncodeToString(b)
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}
