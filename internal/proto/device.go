package proto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"

	"golang.org/x/crypto/nacl/box"
)

// Devices without an agent (routers, access points, switches) are monitored by
// a relay: an ordinary agent near them that polls them and reports each one as
// an endpoint of its own. A connection tells the relay what to poll. Most lead
// to one device; a UniFi controller leads to all the devices it manages.

// RelayVersion is what an agent reports in SystemInfo.Relay when it can poll
// devices.
const RelayVersion = 1

// DeviceHeader names the endpoint a relay's request is about. The server only
// accepts endpoints that belong to one of the relay's connections.
const DeviceHeader = "X-Ranium-Device"

// Connection types. They are also the SystemInfo.OS of the devices, except
// that SNMP devices are reported as OSNetwork.
const (
	ConnRouterOS = "routeros"
	ConnUniFi    = "unifi"
	ConnSNMP     = "snmp"

	OSNetwork = "network"
)

// MaxInterfaces bounds the interfaces reported for one device.
const MaxInterfaces = 128

// ConnectionOptions are the settings of a connection that aren't secret.
type ConnectionOptions struct {
	// AllowChanges permits updates and restarts. Without it the relay only reads.
	AllowChanges bool `json:"allow_changes"`
	// TrafficInterface is charted as the device's traffic. Empty means the
	// interface with the default route.
	TrafficInterface string `json:"traffic_interface,omitempty"`
	Site             string `json:"site,omitempty"` // UniFi site name; empty for all
}

// Connection is what a relay needs to poll a device or controller.
type Connection struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Address string            `json:"address"` // host or host:port
	Options ConnectionOptions `json:"options"`
	Secret  string            `json:"secret"` // a sealed ConnectionSecret
}

// ConnectionSecret holds a connection's credentials. It is sealed to the
// relay's key when it is entered, so the server can't read it back. Type and
// Address are included so that the credentials can't be redirected to another
// host: the relay refuses to use them if they don't match the connection.
type ConnectionSecret struct {
	Type      string `json:"type"`
	Address   string `json:"address"`
	Username  string `json:"username,omitempty"`  // RouterOS, SNMPv3
	Password  string `json:"password,omitempty"`  // RouterOS, SNMPv3 authentication
	Privacy   string `json:"privacy,omitempty"`   // SNMPv3 encryption password
	Community string `json:"community,omitempty"` // SNMPv2c
	APIKey    string `json:"api_key,omitempty"`   // UniFi
}

// NewRelayKey returns a key pair for sealing credentials, base64-encoded.
func NewRelayKey() (public, private string, err error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub[:]), base64.StdEncoding.EncodeToString(priv[:]), nil
}

func relayKey(s string) (*[32]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid relay key")
	}
	return (*[32]byte)(b), nil
}

// Seal encrypts the credentials so that only the relay can read them.
func (c ConnectionSecret) Seal(public string) (string, error) {
	pub, err := relayKey(public)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	out, err := box.SealAnonymous(nil, b, pub, rand.Reader)
	return base64.StdEncoding.EncodeToString(out), err
}

// OpenSecret decrypts the credentials of a connection.
func OpenSecret(c Connection, public, private string) (s ConnectionSecret, err error) {
	pub, err := relayKey(public)
	if err != nil {
		return s, err
	}
	priv, err := relayKey(private)
	if err != nil {
		return s, err
	}
	raw, err := base64.StdEncoding.DecodeString(c.Secret)
	if err != nil {
		return s, errors.New("the stored credentials are damaged: enter them again")
	}
	b, ok := box.OpenAnonymous(nil, raw, pub, priv)
	if !ok {
		return s, errors.New("this agent can't read the stored credentials, probably because it was reinstalled: enter them again")
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	if s.Type != c.Type || s.Address != c.Address {
		return ConnectionSecret{}, errors.New("the credentials were entered for another address: enter them again")
	}
	return s, nil
}

// RelayPoll is the answer to a relay's long poll.
type RelayPoll struct {
	// Hash identifies the relay's connections. Connections is only set when it
	// differs from the hash the relay sent.
	Hash        string       `json:"hash"`
	Connections []Connection `json:"connections,omitempty"`
	Jobs        []DeviceJob  `json:"jobs,omitempty"`
}

type DeviceJob struct {
	EndpointID   string `json:"endpoint_id"`
	ConnectionID string `json:"connection_id"`
	Key          string `json:"key"` // see DeviceEnrollRequest
	Job          Job    `json:"job"`
}

// DeviceEnrollRequest asks for the endpoint of a device, which is created the
// first time. Key tells the devices of a connection apart and is empty if there
// is only one.
type DeviceEnrollRequest struct {
	ConnectionID string `json:"connection_id"`
	Key          string `json:"key"`
	Hostname     string `json:"hostname"`
}

type DeviceEnrollResponse struct {
	EndpointID string `json:"endpoint_id"`
}

// ConnectionStatus is the outcome of the latest poll of a connection.
type ConnectionStatus struct {
	ConnectionID string `json:"connection_id"`
	Error        string `json:"error,omitempty"`
	Devices      int    `json:"devices"`
	// Certificate says how the device's identity is checked: "verified", or the
	// SHA-256 fingerprint that was accepted on the first connection.
	Certificate string `json:"certificate,omitempty"`
}

// InterfaceStats is one network interface of a device.
type InterfaceStats struct {
	Name     string  `json:"name"`
	Type     string  `json:"type,omitempty"`
	Comment  string  `json:"comment,omitempty"`
	MAC      string  `json:"mac,omitempty"`
	Up       bool    `json:"up"`
	Disabled bool    `json:"disabled,omitempty"`
	Speed    uint64  `json:"speed,omitempty"` // bits/s, 0 if unknown
	RxBps    float64 `json:"rx_bps"`          // bytes/s
	TxBps    float64 `json:"tx_bps"`
	Errors   uint64  `json:"errors,omitempty"`  // since the counters were reset
	Traffic  bool    `json:"traffic,omitempty"` // charted as the device's traffic
}

// RadioStats is one radio of an access point.
type RadioStats struct {
	Band    string  `json:"band"`              // "2.4 GHz"
	Retries float64 `json:"retries,omitempty"` // percent of transmissions
}

// What Metrics.Lacks can name.
const (
	LacksCPU   = "cpu"
	LacksMem   = "mem"
	LacksSwap  = "swap"
	LacksLoad  = "load"
	LacksDisks = "disks"
	LacksNet   = "net"
	LacksProcs = "procs"
)
