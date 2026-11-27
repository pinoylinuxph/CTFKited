# Dependency management

## 1. Profiles

`setup` and `doctor` understand `core`, `forensic`, `web`, `crypto`, `reverse`, `pwn`, and `all`. A profile declares required native functionality, optional tool enhancements, supported package names per distribution, and Python backend environments where applicable.

## 2. Doctor

Doctor detects distribution, architecture, package manager, executable presence and version, Python compatibility, virtual environments, SQLite status, and sandbox capability. It reports per-analyzer readiness and distinguishes required dependencies from optional enhancements.

Detection is read-only and works offline. Unknown versions are reported as unknown, not compatible.

## 3. Setup

Setup first prints an installation plan containing repository/source, package names, expected capabilities, disk implications where known, and commands. Without explicit approval it makes no changes.

It uses supported distribution package managers and trusted project package indexes. It never invokes `sudo` silently or downloads and executes arbitrary scripts. If elevated access is required, it prints the exact operator-run command.

Repeated setup is idempotent. An explicit non-interactive approval option is supported for controlled automation.

## 4. Python environments

Specialized V2 backends use separate locked virtual environments when their dependency sets are large or incompatible. System Python is never modified. Native analyzers continue to work when a Python backend is absent.

Lock files include hashes where the package tooling supports them. Backend capability/version discovery runs through the same worker protocol used for analysis.
