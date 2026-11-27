# Product requirements

## 1. Product statement

CTFKited reduces repetitive CTF analysis while preserving evidence, operational safety, and operator control. Its success metric is useful, reproducible evidence—not the number of subprocesses launched.

CTFKited supports digital forensics, web analysis, cryptography, reverse engineering, and pwn reconnaissance. It operates locally as a CLI without permanent infrastructure.

## 2. Evidence vocabulary

Every user-facing result must use one of these meanings consistently:

| Term | Meaning |
|---|---|
| Observed evidence | Directly read from an input or deterministic tool output |
| Verified local result | Reproduced by a bounded local operation under stated conditions |
| Heuristic indicator | Suggestive signal that requires validation |
| Hypothesis | Proposed explanation or next step, not a finding of fact |
| Flag candidate | Pattern match with provenance; never proof of CTF acceptance |
| Verified flag | Candidate manually marked verified by the operator |

Confidence describes evidence strength. Severity describes potential impact. They must remain separate.

## 3. Platform and technology

### V1-PLATFORM-001 — Primary runtime

The primary supported target is Ubuntu 24.04 LTS on amd64. Current Kali Linux amd64 is secondary. Linux arm64 may be supported after testing. Compatibility must not be claimed without recorded verification.

### V1-PLATFORM-002 — Go ownership

The application must be implemented primarily in a supported, pinned Go release. Cobra owns CLI parsing; Bubble Tea, Bubbles, and Lip Gloss implement the interactive terminal; `modernc.org/sqlite` is the preferred SQLite driver; TOML stores user configuration and workflow recipes.

### V2-PLATFORM-003 — Optional Python

Python 3.12 or a documented compatible release may implement only specialized capabilities that are impractical in Go. Each backend runs in an isolated virtual environment behind the versioned JSONL protocol.

## 4. Milestone 1 requirements

### V1-CLI-001 — Command surface

The binary must expose `version`, `doctor`, `setup`, `forensic`, `web`, `crypto`, `reverse`, `pwn`, `auto`, `flags`, `session`, `report`, and `config` commands. Common flags and applicability are defined in [CLI reference](cli-reference.md).

### V1-ANALYZER-001 — Five useful analyzers

Each category analyzer must perform native, real analysis. An implementation that only shells out, returns placeholders, or fabricates findings is incomplete. Detailed minimum behavior is in [Analyzer specifications](analyzers.md).

### V1-EVENT-001 — Live operation

Analysis must immediately emit lifecycle information and continue streaming processed events. TUI, plain, and JSONL presentation consume the same event stream without controlling analyzer execution.

### V1-DATA-001 — Durable sessions

SQLite must persist sessions, tasks, analyzers, important events, findings, artifacts, flag candidates, tool executions, configuration snapshots, and schema migrations. Large artifacts and raw logs stay on disk and are referenced by path and hash.

### V1-SAFE-001 — Execution modes

Safe mode is the default. Active mode requires explicit network scope. Sandbox mode requires an approved, verified isolation mechanism. A timeout alone is not a sandbox.

### V1-SCOPE-001 — Network confinement

Initial URLs, redirects, DNS results, re-resolutions, ports, paths, and secondary connections must remain within explicit scope. If an external tool cannot be constrained at both application and network layers where strict enforcement is requested, execution fails closed.

### V1-FLAG-001 — Centralized candidate detection

Configurable regular expressions detect and deduplicate candidates across a session. Records include source, artifact location where available, transformation history, confidence, and verification status. CTFKited never submits a flag.

### V1-REPORT-001 — Reproducible output

Every run produces a manifest, structured summary, human summary, event log, findings, flag list, logs, and artifact references. It records analyzer version, input hash, mode, parameters, timing, status, warnings, errors, and relevant tool versions.

### V1-DEPS-001 — Graceful dependency behavior

`doctor` reports capabilities and missing enhancements. `setup` shows a plan before changes, requires explicit approval, never silently invokes `sudo`, and is idempotent. Missing optional tools reduce specific capabilities without disabling unrelated native analysis.

## 5. Milestone 2 requirements

Milestone 2 starts only after every V1 acceptance item is linked to passing evidence.

### V2-WORKFLOW-001 — Typed workflows

Validated recipes define registered operations and dependencies. Recipes cannot execute arbitrary shell commands. The Go workflow engine enforces retries, timeouts, cancellation, limits, artifact handoffs, conditions, and persistent state.

### V2-RECURSION-001 — Recursive analysis

Recovered artifacts may be classified and dispatched across analyzers with parent-child provenance, hashing, deduplication, cycle detection, and strict depth/file/byte/time budgets. Discovered binaries are never executed automatically.

### V2-PYTHON-001 — Specialized workers

Go launches workers with structured requests over stdin and accepts only bounded, schema-valid JSONL events on stdout. Diagnostics use stderr. Workers cannot open SQLite or expand network scope.

### V2-ACTIVE-001 — Authorized active testing

Scoped crawling and controlled tests use request budgets, rate limiting, bounded concurrency, DNS/redirect enforcement, and evidence-based result states. Indicators are not automatically classified as confirmed vulnerabilities.

### V2-EXPLOIT-001 — Registered exploitation

Only registered, deterministic recipes may perform bounded exploitation against explicitly authorized targets after prerequisite and approval checks. Outcome validation and evidence are mandatory; process success alone is not exploit success.

### V2-RESUME-001 — Safe recovery

Checkpointed, idempotent operations may resume. Side-effecting exploit attempts never replay after interruption without renewed operator approval.

## 6. Global prohibitions

The product must not include AI agents, LLM integrations, ARTEX, a web frontend, a permanent daemon, an external database, automatic flag submission, unbounded extraction or crawling, shell-interpreted challenge content, silent host execution, or fabricated results.

Tests must use local fixtures and controlled local services. Public targets require explicit authorization and are not part of ordinary test execution.
