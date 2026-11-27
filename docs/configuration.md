# Configuration

## 1. Precedence and location

Configuration precedence is command-line option, explicit configuration file, user configuration, then built-in default. Environment variables are limited to XDG path selection and documented non-secret operational settings; arbitrary environment-to-config reflection is prohibited.

Default locations:

- Configuration: `$XDG_CONFIG_HOME/ctfkited/config.toml` or `~/.config/ctfkited/config.toml`
- Data/database/results: `$XDG_DATA_HOME/ctfkited` or `~/.local/share/ctfkited`
- Cache: `$XDG_CACHE_HOME/ctfkited` or `~/.cache/ctfkited`

## 2. Proposed schema

```toml
[database]
busy_timeout_ms = 5000

[ui]
refresh_ms = 250
max_recent_findings = 50

[limits]
timeout_seconds = 120
max_file_bytes = 536870912
max_output_bytes = 4194304
max_artifact_bytes = 104857600
max_artifact_files = 100
max_recursion_depth = 3
max_candidates = 128
max_requests = 100
concurrency = 4
event_queue = 512
subprocesses = 2
temporary_disk_bytes = 1073741824

[flags]
patterns = [
  '(?i)flag\{[^}\r\n]{1,256}\}',
  'CTF\{[^}\r\n]{1,256}\}'
]

[sandbox]
provider = "auto"
network = "none"
memory_mb = 1024
processes = 64
cpu_seconds = 60
```

Patterns are examples, not a competition assumption. Invalid regular expressions fail configuration validation before analysis.

## 3. Scope schema

```toml
name = "local-challenge"
hostnames = ["challenge.test"]
cidrs = ["127.0.0.1/32"]
ports = [8080]
schemes = ["http"]
paths = ["/"]
allow_private = true

[rate_limit]
requests_per_second = 5
burst = 2
```

Local/private access is explicit. Hostname allowlisting and CIDR allowlisting are both applied: DNS results must land in an allowed CIDR unless a policy explicitly defines a safe alternative.

## 4. Validation

Validation rejects non-positive limits, unsafe queue sizes, unsupported modes/providers, duplicate analyzer IDs, invalid patterns/CIDRs, request concurrency above the hard ceiling without explicit override, and paths that cannot be resolved safely.

The effective redacted configuration and hash are stored per session. Scope changes are separately auditable.
