// Package protocol defines the wire contract between rpm-core and a node's
// reload-agent. The agent is the only component permitted to change what nginx
// is serving, so this surface is deliberately tiny and every mutation is
// validate-first, atomic and reversible.
package protocol

// Version range this agent speaks. rpm-core refuses to drive a node outside the
// range it supports rather than shipping a bundle the agent would misparse
// (ADR-009 §10.5).
const (
	VersionMin = 1
	VersionMax = 1
)

// HeaderProtocol carries the caller's protocol version on every request.
const (
	HeaderProtocol = "X-RPM-Protocol"
	HeaderRev      = "X-RPM-Rev"
)

type Status struct {
	ProtocolMin  int     `json:"protocol_min"`
	ProtocolMax  int     `json:"protocol_max"`
	NodeID       string  `json:"node_id"`
	NginxVersion string  `json:"nginx_version"`
	CurrentRev   int64   `json:"current_rev"`
	PreviousRev  int64   `json:"previous_rev"`
	StagedRevs   []int64 `json:"staged_revs"`

	// AgentVersion and Capabilities let the control plane ask an agent what it
	// can do instead of inferring it from a version number it has to keep a
	// table for. An agent that predates a feature simply does not list it, and
	// is never handed work it would fail or, worse, silently ignore.
	AgentVersion string   `json:"agent_version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`

	// Inventory is what this node ACTUALLY holds, per host: the fingerprint of
	// the configuration on disk. The control plane compares it against what it
	// last sent. Equal means converged; different means the node was changed
	// outside the panel, which is the one thing intent alone cannot reveal.
	Inventory map[string]string `json:"inventory,omitempty"`

	// WAFModes is the mode ACTUALLY in force on this node, read from the
	// policy file open-appsec is using, keyed by domain. The key "" is the
	// default that applies to anything not named.
	//
	// Every other field here reports what was sent. This reports what is.
	WAFModes map[string]string `json:"waf_modes,omitempty"`

	// Requests is a monotonic count per host name, plus "__total__". The
	// control plane stores deltas between polls, so a worker restart reads
	// as a gap rather than as a negative.
	Requests map[string]int64 `json:"requests,omitempty"`

	// Metrics is what this proxy is costing. Nil from an agent that predates
	// it, which the panel shows as "not reported" rather than as zero.
	Metrics *Metrics `json:"metrics,omitempty"`
}

// Capabilities this build supports. Add to this list when a feature lands, and
// never remove one without a protocol bump: the control plane treats absence
// as "cannot do it".
var AgentCapabilities = []string{
	"stage", "validate", "activate", "rollback",
	"enforcement-probe",   // proves blocking before calling a reload healthy
	"enforcement-reasons", // distinguishes not_required from not_verified
	"inventory",           // reports what is actually on disk, for drift
}

// AgentVersion is stamped at build time; the fallback keeps a dev build honest
// rather than claiming a release number it is not.
var AgentVersion = "dev"

type ValidateRequest struct {
	Rev int64 `json:"rev"`
}

type ValidateResponse struct {
	Rev    int64  `json:"rev"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

type ActivateRequest struct {
	Rev int64 `json:"rev"`
}

// Stage names where an activation got to, so rpm-core can report the real failure
// point against the right field in the UI instead of a generic error.
type Stage string

const (
	StageValidate   Stage = "validate"
	StageFlip       Stage = "flip"
	StageReload     Stage = "reload"
	StageActive     Stage = "active"
	StageRolledBack Stage = "rolled_back"
)

type ActivateResponse struct {
	Rev          int64  `json:"rev"`
	OK           bool   `json:"ok"`
	Stage        Stage  `json:"stage"`
	Output       string `json:"output"`
	RolledBackTo int64  `json:"rolled_back_to,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
}

type Error struct {
	Error string `json:"error"`
}

// Metrics mirrors the agent's metrics snapshot. Duplicated here rather than
// imported so the protocol package stays free of the agent's internals.
type Metrics struct {
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`
	CPUPercent float64 `json:"cpu_percent"`
	MemUsedMB  int64   `json:"mem_used_mb"`
	MemTotalMB int64   `json:"mem_total_mb"`
	DiskUsedMB int64   `json:"disk_used_mb"`
	DiskFreeMB int64   `json:"disk_free_mb"`
	Uptime     int64   `json:"uptime_seconds"`
	At         string  `json:"at"`
}
