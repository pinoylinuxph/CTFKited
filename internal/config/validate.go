package config

import (
	"fmt"
	"regexp"
)

func validate(config Config) error {
	if config.SchemaVersion != 1 {
		return fmt.Errorf("unsupported configuration schema version %d", config.SchemaVersion)
	}
	if err := positive("database.busy_timeout_ms", config.Database.BusyTimeoutMS); err != nil {
		return err
	}
	if err := positive("ui.refresh_ms", config.UI.RefreshMS); err != nil {
		return err
	}
	if err := positive("ui.max_recent_findings", config.UI.MaxRecentFindings); err != nil {
		return err
	}
	if err := validateLimits(config.Limits, ApprovedHardLimits()); err != nil {
		return err
	}
	if config.Sandbox.Provider != "auto" {
		return fmt.Errorf("unsupported sandbox.provider %q", config.Sandbox.Provider)
	}
	if config.Sandbox.Network != "none" {
		return fmt.Errorf("unsupported sandbox.network %q", config.Sandbox.Network)
	}
	if err := positive("sandbox.memory_mb", config.Sandbox.MemoryMB); err != nil {
		return err
	}
	if err := maximum("sandbox.memory_mb", config.Sandbox.MemoryMB, approvedHardLimits.SandboxMemoryMB); err != nil {
		return err
	}
	if err := positive("sandbox.processes", config.Sandbox.Processes); err != nil {
		return err
	}
	if err := maximum("sandbox.processes", config.Sandbox.Processes, approvedHardLimits.SandboxProcesses); err != nil {
		return err
	}
	if err := positive("sandbox.cpu_seconds", config.Sandbox.CPUSeconds); err != nil {
		return err
	}
	if err := maximum("sandbox.cpu_seconds", config.Sandbox.CPUSeconds, approvedHardLimits.SandboxCPUSeconds); err != nil {
		return err
	}
	if len(config.Flags.Patterns) == 0 {
		return fmt.Errorf("flags.patterns must not be empty")
	}
	for index, pattern := range config.Flags.Patterns {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("compile flags.patterns[%d]: %w", index, err)
		}
	}

	return nil
}

func validateLimits(limits Limits, hard HardLimits) error {
	values := []struct {
		name  string
		value int64
		max   int64
	}{
		{"limits.timeout_seconds", limits.TimeoutSeconds, hard.TimeoutSeconds},
		{"limits.max_file_bytes", limits.MaxFileBytes, hard.MaxFileBytes},
		{"limits.max_output_bytes", limits.MaxOutputBytes, hard.MaxOutputBytes},
		{"limits.max_artifact_bytes", limits.MaxArtifactBytes, hard.MaxArtifactBytes},
		{"limits.max_artifact_files", limits.MaxArtifactFiles, hard.MaxArtifactFiles},
		{"limits.max_recursion_depth", limits.MaxRecursionDepth, hard.MaxRecursionDepth},
		{"limits.max_candidates", limits.MaxCandidates, hard.MaxCandidates},
		{"limits.max_requests", limits.MaxRequests, hard.MaxRequests},
		{"limits.concurrency", limits.Concurrency, hard.Concurrency},
		{"limits.event_queue", limits.EventQueue, hard.EventQueue},
		{"limits.subprocesses", limits.Subprocesses, hard.Subprocesses},
		{"limits.temporary_disk_bytes", limits.TemporaryDiskBytes, hard.TemporaryDiskBytes},
	}
	for _, item := range values {
		if err := positive(item.name, item.value); err != nil {
			return err
		}
		if err := maximum(item.name, item.value, item.max); err != nil {
			return err
		}
	}

	return nil
}

func positive(name string, value int64) error {
	if value <= 0 {
		return fmt.Errorf("%s must be positive", name)
	}
	return nil
}

func maximum(name string, value, maximumValue int64) error {
	if value > maximumValue {
		return fmt.Errorf("%s exceeds hard ceiling %d", name, maximumValue)
	}
	return nil
}
