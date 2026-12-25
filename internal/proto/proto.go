// Package proto defines the wire types shared by the Ranium server and agent.
package proto

import "encoding/json"

// Job types understood by the agent.
const (
	JobScan   = "scan"   // refresh package metadata and report available updates
	JobPatch  = "patch"  // install updates
	JobReboot = "reboot" // reboot the endpoint
	JobSensor = "sensor" // answer a question (run a sensor) and return rows
	// JobUpdateAgent replaces the agent binary with the one the server serves.
	JobUpdateAgent = "update_agent"
	JobHardening   = "hardening" // run the configuration checks and report them
)

// Job statuses.
const (
	StatusPending   = "pending" // waiting for its rollout wave
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
	StatusExpired   = "expired"
)

type EnrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	MachineID   string `json:"machine_id"`
	Hostname    string `json:"hostname"`
}

type EnrollResponse struct {
	EndpointID string `json:"endpoint_id"`
	Token      string `json:"token"`
}

// SystemInfo is the slowly-changing identity/inventory of an endpoint.
type SystemInfo struct {
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"`               // windows | linux
	Platform        string   `json:"platform"`         // ubuntu, alpine, fedora, Microsoft Windows 11 Pro ...
	PlatformFamily  string   `json:"platform_family"`  // debian, rhel, alpine, Standalone Workstation ...
	PlatformVersion string   `json:"platform_version"` // 24.04, 3.20.1, 10.0.22631 ...
	KernelVersion   string   `json:"kernel_version"`
	Arch            string   `json:"arch"`
	PkgManager      string   `json:"pkg_manager"` // apt | dnf | apk | windows | none
	AgentVersion    string   `json:"agent_version"`
	AgentSHA256     string   `json:"agent_sha256,omitempty"`
	PatchPolicy     int      `json:"patch_policy,omitempty"` // PatchPolicyVersion, 0 on older agents
	Hardening       int      `json:"hardening,omitempty"`    // HardeningVersion, 0 on older agents
	CPUModel        string   `json:"cpu_model"`
	CPUCores        int      `json:"cpu_cores"`
	MemTotal        uint64   `json:"mem_total"`
	BootTime        int64    `json:"boot_time"`
	IPs             []string `json:"ips"`

	// Agents that can monitor devices for the server (device.go).
	Relay    int    `json:"relay,omitempty"`     // RelayVersion, 0 on older agents
	RelayKey string `json:"relay_key,omitempty"` // public key for sealing credentials

	// Devices monitored through a relay only.
	Model    string   `json:"model,omitempty"`
	Serial   string   `json:"serial,omitempty"`
	Supports []string `json:"supports,omitempty"` // the kinds of jobs that work on it
}

type DiskUsage struct {
	Mount   string  `json:"mount"`
	FSType  string  `json:"fstype"`
	Total   uint64  `json:"total"`
	Used    uint64  `json:"used"`
	Percent float64 `json:"percent"`
}

// Metrics is a point-in-time sample of resource usage.
type Metrics struct {
	TS          int64       `json:"ts"`
	CPUPercent  float64     `json:"cpu_percent"`
	MemUsed     uint64      `json:"mem_used"`
	MemTotal    uint64      `json:"mem_total"`
	MemPercent  float64     `json:"mem_percent"`
	SwapPercent float64     `json:"swap_percent"`
	Load1       float64     `json:"load1"`
	Load5       float64     `json:"load5"`
	Load15      float64     `json:"load15"`
	Disks       []DiskUsage `json:"disks"`
	NetRxBps    float64     `json:"net_rx_bps"`
	NetTxBps    float64     `json:"net_tx_bps"`
	Procs       int         `json:"procs"`
	Uptime      uint64      `json:"uptime"`

	// Devices monitored through a relay only (device.go).
	Lacks      []string         `json:"lacks,omitempty"` // values the device doesn't provide
	Interfaces []InterfaceStats `json:"interfaces,omitempty"`
	Radios     []RadioStats     `json:"radios,omitempty"`
	Clients    *int             `json:"clients,omitempty"` // connected to an access point or switch
}

// MaxDiskPercent returns the fullest filesystem's usage.
func (m Metrics) MaxDiskPercent() float64 {
	var max float64
	for _, d := range m.Disks {
		if d.Percent > max {
			max = d.Percent
		}
	}
	return max
}

type CheckinRequest struct {
	Info    SystemInfo `json:"info"`
	Metrics Metrics    `json:"metrics"`
	// Software is missing from older agents and until the first collection.
	Software *SoftwareStatus `json:"software,omitempty"`
}

type CheckinResponse struct {
	CheckinInterval int `json:"checkin_interval"` // seconds
	// WantSoftware asks for a full software report. Older servers never set it.
	WantSoftware bool `json:"want_software,omitempty"`
}

// Update is a single available software update.
type Update struct {
	ID             string `json:"id"` // package name, or Windows Update ID
	Name           string `json:"name"`
	Title          string `json:"title,omitempty"`
	CurrentVersion string `json:"current_version,omitempty"`
	NewVersion     string `json:"new_version,omitempty"`
	Arch           string `json:"arch,omitempty"`
	Repo           string `json:"repo,omitempty"`
	Severity       string `json:"severity"` // critical | important | moderate | low | unknown
	Security       bool   `json:"security"`
	KB             string `json:"kb,omitempty"`
	SizeBytes      int64  `json:"size_bytes,omitempty"`
}

type InventoryReport struct {
	Updates        []Update `json:"updates"`
	RebootRequired bool     `json:"reboot_required"`
	ScannedAt      int64    `json:"scanned_at"`
	Error          string   `json:"error,omitempty"`
}

type Job struct {
	ID     int64           `json:"id"`
	Type   string          `json:"type"`
	Params json.RawMessage `json:"params"`
}

type PollResponse struct {
	Jobs []Job `json:"jobs"`
	// LiveProcesses asks the agent to start streaming process snapshots.
	LiveProcesses bool `json:"live_processes,omitempty"`
	// Relay asks the agent to start polling devices (device.go).
	Relay bool `json:"relay,omitempty"`
}

// RolloutParams makes an agent update proceed in waves (action params).
type RolloutParams struct {
	BatchSize   int `json:"batch_size"`
	MaxFailures int `json:"max_failures"`
}

// PatchRollout makes a patch deployment proceed in waves (action params).
type PatchRollout struct {
	RolloutParams
	CanaryTag   string   `json:"canary_tag,omitempty"`   // endpoints with this tag go first, as their own stage
	SoakMinutes int      `json:"soak_minutes,omitempty"` // wait between waves
	Services    []string `json:"services,omitempty"`     // must be running after patching
	// Canaries is how many jobs belong to the canary stage; set by the server.
	Canaries int `json:"canaries,omitempty"`
}

// UpdateAgentParams names the binary to download from /download/<File>.
type UpdateAgentParams struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// ProcessSnapshot is one frame of the live process view.
type ProcessSnapshot struct {
	Time       int64     `json:"time"`
	CPUPercent float64   `json:"cpu_percent"`
	MemPercent float64   `json:"mem_percent"`
	MemTotal   uint64    `json:"mem_total"`
	MemUsed    uint64    `json:"mem_used"`
	Load1      float64   `json:"load1"`
	Total      int       `json:"total"`   // processes on the machine
	Running    int       `json:"running"` // in the running state
	Procs      []Process `json:"procs"`   // the busiest, see MaxLiveProcs
	IORead     uint64    `json:"io_r"`    // all processes, bytes/s
	IOWrite    uint64    `json:"io_w"`
}

// MaxLiveProcs bounds the processes in one snapshot.
const MaxLiveProcs = 150

type Process struct {
	PID        int32   `json:"pid"`
	PPID       int32   `json:"ppid"`
	Name       string  `json:"name"`
	User       string  `json:"user"`
	Status     string  `json:"status"`
	CPUPercent float64 `json:"cpu"`
	MemPercent float64 `json:"mem"`
	RSS        uint64  `json:"rss"`
	IORead     uint64  `json:"io_r"` // disk bytes read per second
	IOWrite    uint64  `json:"io_w"` // disk bytes written per second
	Threads    int32   `json:"threads"`
	Started    int64   `json:"started"`
	Cmdline    string  `json:"cmd"`
}

// LiveAck is the server's reply to a snapshot: whether to keep streaming.
type LiveAck struct {
	Continue bool `json:"continue"`
	Interval int  `json:"interval"` // seconds until the next snapshot
}

// Patch modes and reboot policies.
const (
	PatchAll      = "all"
	PatchSecurity = "security"
	PatchSelected = "selected"

	RebootNever      = "never"
	RebootIfRequired = "if_required"
	RebootAlways     = "always"
)

type PatchParams struct {
	Mode     string   `json:"mode"`
	Packages []string `json:"packages,omitempty"` // Update.ID values when Mode == selected
	Reboot   string   `json:"reboot"`

	Policy *PatchPolicy `json:"policy,omitempty"` // set by the server when patch rules apply
}

// PatchResult is the result of a successful patch job. Agents that predate it
// report none; the server then goes by the job's output.
type PatchResult struct {
	Reboot bool `json:"reboot"` // the agent reboots the endpoint right after reporting this
	// Rebooted means the endpoint restarted during the job and is already back.
	// Only devices monitored through a relay report it.
	Rebooted bool `json:"rebooted,omitempty"`
}

type SensorParams struct {
	Sensor string `json:"sensor"`
	Arg    string `json:"arg,omitempty"`
}

type SensorResult struct {
	Rows []string `json:"rows"`
}

type JobProgress struct {
	Output string `json:"output"`
}

type JobResult struct {
	Status string          `json:"status"` // succeeded | failed
	Output string          `json:"output"`
	Result json.RawMessage `json:"result,omitempty"`
}

// SensorDef describes a question that can be asked of endpoints.
type SensorDef struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description"`
	ArgLabel    string `json:"arg_label,omitempty"` // empty means the sensor takes no argument
}

// Sensors is the catalogue shared by server (for the UI) and agent (for execution).
var Sensors = []SensorDef{
	{Name: "os", Label: "Operating System", Description: "Platform name and version"},
	{Name: "kernel", Label: "Kernel Version", Description: "Running kernel / OS build"},
	{Name: "agent_version", Label: "Agent Version", Description: "Installed Ranium agent version"},
	{Name: "uptime_days", Label: "Uptime (days)", Description: "Whole days since last boot"},
	{Name: "reboot_required", Label: "Reboot Required", Description: "Whether a reboot is pending"},
	{Name: "pending_updates", Label: "Pending Update Count", Description: "Number of available updates (from a fresh scan)"},
	{Name: "package_version", Label: "Installed Package Version", Description: "Installed version of a package/program", ArgLabel: "Package or program name"},
	{Name: "package_search", Label: "Installed Packages Matching", Description: "Installed packages whose name contains the text", ArgLabel: "Name contains"},
	{Name: "service_status", Label: "Service Status", Description: "State of a system service", ArgLabel: "Service name"},
	{Name: "listening_ports", Label: "Listening Ports", Description: "TCP/UDP ports in LISTEN state with owning process"},
	{Name: "top_processes", Label: "Top Processes (CPU)", Description: "Five processes using the most CPU"},
	{Name: "logged_in_users", Label: "Logged-in Users", Description: "Interactive user sessions"},
	{Name: "file_exists", Label: "File Exists", Description: "Whether a path exists", ArgLabel: "Path"},
	{Name: "file_sha256", Label: "File SHA-256", Description: "SHA-256 hash of a file", ArgLabel: "Path"},
}

func SensorByName(name string) (SensorDef, bool) {
	for _, s := range Sensors {
		if s.Name == name {
			return s, true
		}
	}
	return SensorDef{}, false
}
