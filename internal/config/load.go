package config

import (
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
)

// LoadInput makes every configuration source explicit to the loader.
type LoadInput struct {
	Environment  Environment
	ExplicitPath string
	Overrides    Overrides
}

// Load resolves configuration without creating filesystem state or reading
// process globals beyond the Environment supplied by the caller.
func Load(input LoadInput) (Config, Locations, error) {
	locations, err := ResolveLocations(input.Environment)
	if err != nil {
		return Config{}, Locations{}, err
	}

	config := Defaults()
	config, err = mergeFile(config, locations.ConfigFile, false)
	if err != nil {
		return Config{}, Locations{}, err
	}
	if input.ExplicitPath != "" {
		config, err = mergeFile(config, input.ExplicitPath, true)
		if err != nil {
			return Config{}, Locations{}, err
		}
	}
	config = applyOverrides(config, input.Overrides)
	if err := validate(config); err != nil {
		return Config{}, Locations{}, err
	}

	return config.Redacted(), locations, nil
}

type fileConfig struct {
	SchemaVersion *int64        `toml:"schema_version"`
	Database      *fileDatabase `toml:"database"`
	UI            *fileUI       `toml:"ui"`
	Limits        *fileLimits   `toml:"limits"`
	Flags         *fileFlags    `toml:"flags"`
	Sandbox       *fileSandbox  `toml:"sandbox"`
}

type fileDatabase struct {
	BusyTimeoutMS *int64 `toml:"busy_timeout_ms"`
}

type fileUI struct {
	RefreshMS         *int64 `toml:"refresh_ms"`
	MaxRecentFindings *int64 `toml:"max_recent_findings"`
}

type fileLimits struct {
	TimeoutSeconds     *int64 `toml:"timeout_seconds"`
	MaxFileBytes       *int64 `toml:"max_file_bytes"`
	MaxOutputBytes     *int64 `toml:"max_output_bytes"`
	MaxArtifactBytes   *int64 `toml:"max_artifact_bytes"`
	MaxArtifactFiles   *int64 `toml:"max_artifact_files"`
	MaxRecursionDepth  *int64 `toml:"max_recursion_depth"`
	MaxCandidates      *int64 `toml:"max_candidates"`
	MaxRequests        *int64 `toml:"max_requests"`
	Concurrency        *int64 `toml:"concurrency"`
	EventQueue         *int64 `toml:"event_queue"`
	Subprocesses       *int64 `toml:"subprocesses"`
	TemporaryDiskBytes *int64 `toml:"temporary_disk_bytes"`
}

type fileFlags struct {
	Patterns *[]string `toml:"patterns"`
}

type fileSandbox struct {
	Provider   *string `toml:"provider"`
	Network    *string `toml:"network"`
	MemoryMB   *int64  `toml:"memory_mb"`
	Processes  *int64  `toml:"processes"`
	CPUSeconds *int64  `toml:"cpu_seconds"`
}

func mergeFile(config Config, path string, required bool) (Config, error) {
	contents, found, err := readConfigFile(path, required)
	if err != nil || !found {
		return config, err
	}

	var document fileConfig
	metadata, err := toml.Decode(string(contents), &document)
	if err != nil {
		return Config{}, fmt.Errorf("decode configuration file %q: %w", path, err)
	}
	if undecoded := metadata.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, key := range undecoded {
			keys = append(keys, key.String())
		}
		return Config{}, fmt.Errorf("configuration file %q contains unknown keys: %s", path, strings.Join(keys, ", "))
	}

	return mergeDocument(config, document), nil
}

func mergeDocument(config Config, document fileConfig) Config {
	if document.SchemaVersion != nil {
		config.SchemaVersion = *document.SchemaVersion
	}
	if document.Database != nil && document.Database.BusyTimeoutMS != nil {
		config.Database.BusyTimeoutMS = *document.Database.BusyTimeoutMS
	}
	if document.UI != nil {
		if document.UI.RefreshMS != nil {
			config.UI.RefreshMS = *document.UI.RefreshMS
		}
		if document.UI.MaxRecentFindings != nil {
			config.UI.MaxRecentFindings = *document.UI.MaxRecentFindings
		}
	}
	if document.Limits != nil {
		mergeLimits(&config.Limits, document.Limits)
	}
	if document.Flags != nil && document.Flags.Patterns != nil {
		config.Flags.Patterns = append([]string(nil), (*document.Flags.Patterns)...)
	}
	if document.Sandbox != nil {
		if document.Sandbox.Provider != nil {
			config.Sandbox.Provider = *document.Sandbox.Provider
		}
		if document.Sandbox.Network != nil {
			config.Sandbox.Network = *document.Sandbox.Network
		}
		if document.Sandbox.MemoryMB != nil {
			config.Sandbox.MemoryMB = *document.Sandbox.MemoryMB
		}
		if document.Sandbox.Processes != nil {
			config.Sandbox.Processes = *document.Sandbox.Processes
		}
		if document.Sandbox.CPUSeconds != nil {
			config.Sandbox.CPUSeconds = *document.Sandbox.CPUSeconds
		}
	}

	return config
}

func mergeLimits(limits *Limits, document *fileLimits) {
	if document.TimeoutSeconds != nil {
		limits.TimeoutSeconds = *document.TimeoutSeconds
	}
	if document.MaxFileBytes != nil {
		limits.MaxFileBytes = *document.MaxFileBytes
	}
	if document.MaxOutputBytes != nil {
		limits.MaxOutputBytes = *document.MaxOutputBytes
	}
	if document.MaxArtifactBytes != nil {
		limits.MaxArtifactBytes = *document.MaxArtifactBytes
	}
	if document.MaxArtifactFiles != nil {
		limits.MaxArtifactFiles = *document.MaxArtifactFiles
	}
	if document.MaxRecursionDepth != nil {
		limits.MaxRecursionDepth = *document.MaxRecursionDepth
	}
	if document.MaxCandidates != nil {
		limits.MaxCandidates = *document.MaxCandidates
	}
	if document.MaxRequests != nil {
		limits.MaxRequests = *document.MaxRequests
	}
	if document.Concurrency != nil {
		limits.Concurrency = *document.Concurrency
	}
	if document.EventQueue != nil {
		limits.EventQueue = *document.EventQueue
	}
	if document.Subprocesses != nil {
		limits.Subprocesses = *document.Subprocesses
	}
	if document.TemporaryDiskBytes != nil {
		limits.TemporaryDiskBytes = *document.TemporaryDiskBytes
	}
}
