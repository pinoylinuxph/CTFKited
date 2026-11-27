# Implementation plan

Each phase must leave the repository buildable and tested. V2 work does not begin until the V1 gate in [Acceptance and traceability](acceptance-criteria.md) is fully evidenced.

The phase descriptions below are decomposed into user-gated implementation units in [P00 — Build overview and unit index](context/decisions/P00-build-overview.md). A phase description does not authorize work by itself; the applicable `Pxx-Uyyy` record controls scope, build edits, execution, evidence, and acceptance.

## Milestone 1

### Phase 1 — Foundation

Create module/toolchain pin, entry point, Cobra root, version command, configuration/XDG handling, structured errors, CI, Makefile, license, and a minimal test harness.

Exit: binary builds; config precedence/validation tests pass; help and version work.

### Phase 2 — Contracts and execution

Implement domain models, analyzer interface/registry, result validation, bounded event bus, cancellation, and controlled subprocess adapter.

Exit: fake analyzer streams events; cancellation terminates its process group; overflow tests prove bounded/coalesced behavior.

### Phase 3 — Persistence and reports

Implement embedded migrations, SQLite repositories, session directories, incremental finding/artifact persistence, JSONL log, and atomic reports.

Exit: empty/upgrade migrations pass; interrupted fake analysis retains committed evidence; manifest hashes verify.

### Phase 4 — Presentation

Implement plain and JSONL sinks first, then Bubble Tea dashboard/panels/log pagination/resize/signal restoration. Keep presentation detached from execution.

Exit: non-TTY defaults to plain; JSONL validates; PTY integration verifies live updates and terminal restoration.

### Phase 5 — Forensics

Implement streaming metadata/hash/type/header/strings/signatures/flags, then optional adapter inventory and PCAP enhancement.

Exit: fixtures produce expected observations; malformed/oversized inputs and archive traversal fail safely.

### Phase 6 — Cryptography

Implement transformations, scoring, bounded candidates, provenance, and test corpus.

Exit: known transformations rank correctly; ambiguous alphabet-only strings do not become high-confidence claims.

### Phase 7 — Scope and web

Implement scope normalization, DNS/connection-time checks, scoped HTTP transport, redirects, HTML inventory, cookie/header observations, robots/sitemap/source maps, and local server fixtures.

Exit: all out-of-scope redirect/DNS/port cases are rejected; dry-run sends zero requests.

### Phase 8 — Reverse

Implement ELF/PE/Mach-O native inspection and optional readelf/objdump/nm adapters.

Exit: valid fixtures report metadata; corrupt/unsupported inputs produce structured errors; no input executes.

### Phase 9 — Pwn

Implement native ELF mitigations/import reconnaissance and optional checksec corroboration.

Exit: known mitigation fixtures match expected state; uncertainty remains explicit.

### Phase 10 — Operations

Implement auto classifier, dependency profiles, doctor/setup plan and approval, session/flags/report/config commands, and verified sandbox adapters.

Exit: every advertised V1 command has CLI integration coverage; setup never changes the system without approval.

### Phase 11 — V1 hardening and release gate

Run unit/integration/security/race tests, representative analyzer fixtures, PTY/TUI checks, migration tests, docs verification, and Ubuntu 24.04 release build. Record unsupported external/platform checks.

## Milestone 2

### Phase 12 — Typed workflow engine

Operation registry, recipe schema/parser, DAG validator, bounded scheduler, conditions, retries, and persistent state.

### Phase 13 — Recursive dispatch

Artifact graph, hashes, dedupe/cycles, budget accounting, classification, deterministic cross-category handoffs.

### Phase 14 — Deep forensics and crypto

Safe extraction/carving/PCAP recovery and budgeted multi-stage decoding using existing V1 analyzers.

### Phase 15 — Active web profiles

Scoped crawler, JavaScript discovery, response comparison, reflection/configuration checks, rate limiting, and evidence state model.

### Phase 16 — Python bridge

Protocol validator, environment discovery, worker lifecycle, output limits, cancellation, and deliberately faulty test workers.

### Phase 17 — Advanced reverse

Optional angr and PyGhidra/Ghidra operations with strict justification and path/time/memory limits.

### Phase 18 — Advanced pwn

Optional pwntools/GDB/gadget operations under verified sandbox policy.

### Phase 19 — Controlled exploitation

Registered recipe interface and harmless local challenge fixtures. Require scope, approval, bounded execution, and outcome validators.

### Phase 20 — Resume and dashboard

Versioned checkpoints, safe resume classification, cancellation history, multi-task dashboard, resource and worker metrics.

### Phase 21 — V2 hardening

Recursive/resource exhaustion tests, protocol isolation tests, local active/exploit tests, interruption durability, performance measurement, and documentation reconciliation.

## Implementation discipline

For each phase:

1. Add failing contract/security tests.
2. Implement the smallest useful correct behavior.
3. Run focused tests and the whole suite.
4. Update documentation and traceability with actual source/test links.
5. Record limitations rather than weakening a claim.

Do not create placeholder packages for later phases or label a command complete because it compiles.
