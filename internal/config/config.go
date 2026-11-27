package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const executableName = "ctfkited"

// Config is the resolved configuration value passed by value to later layers.
// Load never retains or mutates it after returning.
type Config struct {
	SchemaVersion int64    `json:"schema_version"`
	Database      Database `json:"database"`
	UI            UI       `json:"ui"`
	Limits        Limits   `json:"limits"`
	Flags         Flags    `json:"flags"`
	Sandbox       Sandbox  `json:"sandbox"`
}

type Database struct {
	BusyTimeoutMS int64 `json:"busy_timeout_ms"`
}

type UI struct {
	RefreshMS         int64 `json:"refresh_ms"`
	MaxRecentFindings int64 `json:"max_recent_findings"`
}

type Limits struct {
	TimeoutSeconds     int64 `json:"timeout_seconds"`
	MaxFileBytes       int64 `json:"max_file_bytes"`
	MaxOutputBytes     int64 `json:"max_output_bytes"`
	MaxArtifactBytes   int64 `json:"max_artifact_bytes"`
	MaxArtifactFiles   int64 `json:"max_artifact_files"`
	MaxRecursionDepth  int64 `json:"max_recursion_depth"`
	MaxCandidates      int64 `json:"max_candidates"`
	MaxRequests        int64 `json:"max_requests"`
	Concurrency        int64 `json:"concurrency"`
	EventQueue         int64 `json:"event_queue"`
	Subprocesses       int64 `json:"subprocesses"`
	TemporaryDiskBytes int64 `json:"temporary_disk_bytes"`
}

type Flags struct {
	Patterns []string `json:"patterns"`
}

type Sandbox struct {
	Provider   string `json:"provider"`
	Network    string `json:"network"`
	MemoryMB   int64  `json:"memory_mb"`
	Processes  int64  `json:"processes"`
	CPUSeconds int64  `json:"cpu_seconds"`
}

// HardLimits is the owner-approved ceiling table. Configuration and typed
// overrides may not exceed it.
type HardLimits struct {
	TimeoutSeconds     int64
	MaxFileBytes       int64
	MaxOutputBytes     int64
	MaxArtifactBytes   int64
	MaxArtifactFiles   int64
	MaxRecursionDepth  int64
	MaxCandidates      int64
	MaxRequests        int64
	Concurrency        int64
	EventQueue         int64
	Subprocesses       int64
	TemporaryDiskBytes int64
	SandboxMemoryMB    int64
	SandboxProcesses   int64
	SandboxCPUSeconds  int64
}

var approvedHardLimits = HardLimits{
	TimeoutSeconds:     3600,
	MaxFileBytes:       4 * 1024 * 1024 * 1024,
	MaxOutputBytes:     64 * 1024 * 1024,
	MaxArtifactBytes:   1024 * 1024 * 1024,
	MaxArtifactFiles:   10000,
	MaxRecursionDepth:  10,
	MaxCandidates:      10000,
	MaxRequests:        10000,
	Concurrency:        32,
	EventQueue:         16384,
	Subprocesses:       16,
	TemporaryDiskBytes: 16 * 1024 * 1024 * 1024,
	SandboxMemoryMB:    8192,
	SandboxProcesses:   256,
	SandboxCPUSeconds:  3600,
}

// ApprovedHardLimits returns the immutable-by-copy owner-approved ceiling table.
func ApprovedHardLimits() HardLimits {
	return approvedHardLimits
}

// Defaults returns a fresh value with the documented conservative defaults.
func Defaults() Config {
	return Config{
		SchemaVersion: 1,
		Database:      Database{BusyTimeoutMS: 5000},
		UI: UI{
			RefreshMS:         250,
			MaxRecentFindings: 50,
		},
		Limits: Limits{
			TimeoutSeconds:     120,
			MaxFileBytes:       536870912,
			MaxOutputBytes:     4194304,
			MaxArtifactBytes:   104857600,
			MaxArtifactFiles:   100,
			MaxRecursionDepth:  3,
			MaxCandidates:      128,
			MaxRequests:        100,
			Concurrency:        4,
			EventQueue:         512,
			Subprocesses:       2,
			TemporaryDiskBytes: 1073741824,
		},
		Flags: Flags{Patterns: []string{
			`(?i)flag\{[^}\r\n]{1,256}\}`,
			`CTF\{[^}\r\n]{1,256}\}`,
		}},
		Sandbox: Sandbox{
			Provider:   "auto",
			Network:    "none",
			MemoryMB:   1024,
			Processes:  64,
			CPUSeconds: 60,
		},
	}
}

// Overrides contains only caller-supplied values. A nil field retains the
// layered value beneath it; later CLI units construct this type explicitly.
type Overrides struct {
	DatabaseBusyTimeoutMS *int64
	UIRefreshMS           *int64
	UIMaxRecentFindings   *int64
	Limits                *LimitOverrides
	FlagPatterns          *[]string
	Sandbox               *SandboxOverrides
}

// LimitOverrides permits only individually named caller overrides.
type LimitOverrides struct {
	TimeoutSeconds     *int64
	MaxFileBytes       *int64
	MaxOutputBytes     *int64
	MaxArtifactBytes   *int64
	MaxArtifactFiles   *int64
	MaxRecursionDepth  *int64
	MaxCandidates      *int64
	MaxRequests        *int64
	Concurrency        *int64
	EventQueue         *int64
	Subprocesses       *int64
	TemporaryDiskBytes *int64
}

// SandboxOverrides permits only individually named caller overrides.
type SandboxOverrides struct {
	Provider   *string
	Network    *string
	MemoryMB   *int64
	Processes  *int64
	CPUSeconds *int64
}

func applyOverrides(config Config, overrides Overrides) Config {
	if overrides.DatabaseBusyTimeoutMS != nil {
		config.Database.BusyTimeoutMS = *overrides.DatabaseBusyTimeoutMS
	}
	if overrides.UIRefreshMS != nil {
		config.UI.RefreshMS = *overrides.UIRefreshMS
	}
	if overrides.UIMaxRecentFindings != nil {
		config.UI.MaxRecentFindings = *overrides.UIMaxRecentFindings
	}
	if overrides.Limits != nil {
		applyLimitOverrides(&config.Limits, overrides.Limits)
	}
	if overrides.FlagPatterns != nil {
		config.Flags.Patterns = append([]string(nil), (*overrides.FlagPatterns)...)
	}
	if overrides.Sandbox != nil {
		applySandboxOverrides(&config.Sandbox, overrides.Sandbox)
	}

	return config
}

func applyLimitOverrides(limits *Limits, overrides *LimitOverrides) {
	if overrides.TimeoutSeconds != nil {
		limits.TimeoutSeconds = *overrides.TimeoutSeconds
	}
	if overrides.MaxFileBytes != nil {
		limits.MaxFileBytes = *overrides.MaxFileBytes
	}
	if overrides.MaxOutputBytes != nil {
		limits.MaxOutputBytes = *overrides.MaxOutputBytes
	}
	if overrides.MaxArtifactBytes != nil {
		limits.MaxArtifactBytes = *overrides.MaxArtifactBytes
	}
	if overrides.MaxArtifactFiles != nil {
		limits.MaxArtifactFiles = *overrides.MaxArtifactFiles
	}
	if overrides.MaxRecursionDepth != nil {
		limits.MaxRecursionDepth = *overrides.MaxRecursionDepth
	}
	if overrides.MaxCandidates != nil {
		limits.MaxCandidates = *overrides.MaxCandidates
	}
	if overrides.MaxRequests != nil {
		limits.MaxRequests = *overrides.MaxRequests
	}
	if overrides.Concurrency != nil {
		limits.Concurrency = *overrides.Concurrency
	}
	if overrides.EventQueue != nil {
		limits.EventQueue = *overrides.EventQueue
	}
	if overrides.Subprocesses != nil {
		limits.Subprocesses = *overrides.Subprocesses
	}
	if overrides.TemporaryDiskBytes != nil {
		limits.TemporaryDiskBytes = *overrides.TemporaryDiskBytes
	}
}

func applySandboxOverrides(sandbox *Sandbox, overrides *SandboxOverrides) {
	if overrides.Provider != nil {
		sandbox.Provider = *overrides.Provider
	}
	if overrides.Network != nil {
		sandbox.Network = *overrides.Network
	}
	if overrides.MemoryMB != nil {
		sandbox.MemoryMB = *overrides.MemoryMB
	}
	if overrides.Processes != nil {
		sandbox.Processes = *overrides.Processes
	}
	if overrides.CPUSeconds != nil {
		sandbox.CPUSeconds = *overrides.CPUSeconds
	}
}

// Redacted returns a copy suitable for later persistence and presentation.
// Schema version 1 has no secret fields, but the copy boundary is deliberate.
func (config Config) Redacted() Config {
	config.Flags.Patterns = append([]string(nil), config.Flags.Patterns...)
	return config
}

// RedactedHash returns a deterministic hash of the redacted effective value.
func (config Config) RedactedHash() (string, error) {
	encoded, err := json.Marshal(config.Redacted())
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
