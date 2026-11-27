# Acceptance and traceability

This is the release checklist and future traceability ledger. `Status` remains **Planned** until linked implementation and test evidence exist.

## V1 gate

| ID | Acceptance criterion | Required evidence | Status |
|---|---|---|---|
| V1-A01 | Go application compiles on Ubuntu 24.04 amd64 | Release build log | Planned |
| V1-A02 | Every documented V1 command behaves correctly | CLI integration suite | Planned |
| V1-A03 | Five analyzers produce real useful evidence | Fixture tests and reports | Planned |
| V1-A04 | SQLite initializes and migrates | Empty/upgrade migration tests | Planned |
| V1-A05 | Findings persist during execution | Interruption integration test | Planned |
| V1-A06 | TUI updates before task completion | PTY timing test | Planned |
| V1-A07 | TUI presents processed findings/metrics | Model and PTY test | Planned |
| V1-A08 | Plain and JSONL work without TTY | Pipe integration tests | Planned |
| V1-A09 | Interactive SSH/tmux-compatible terminal behavior | PTY plus documented manual check | Planned |
| V1-A10 | Dependencies detected accurately | Mock PATH/version tests | Planned |
| V1-A11 | Missing optional tools degrade gracefully | Empty PATH analyzer tests | Planned |
| V1-A12 | Configured flag detection and provenance work | Regex/dedup/transformation tests | Planned |
| V1-A13 | Subprocess timeouts/cancellation/output limits work | Process-tree tests | Planned |
| V1-A14 | Execution modes are enforced | Policy matrix tests | Planned |
| V1-A15 | Network cannot escape scope | Local redirect/DNS/port tests | Planned |
| V1-A16 | Malformed inputs fail controllably | Fuzz/security corpus | Planned |
| V1-A17 | Reports contain verifiable metadata | Schema/hash tests | Planned |
| V1-A18 | Unknown binaries never execute without isolation | Spy fixture and sandbox-negative tests | Planned |
| V1-A19 | Unit/integration/security/race suites pass | Recorded commands/results | Planned |
| V1-A20 | Documentation matches advertised behavior | Doc/CLI/schema review | Planned |

## V2 gate

| ID | Acceptance criterion | Required evidence | Status |
|---|---|---|---|
| V2-A01 | All V1 evidence remains passing | Full regression run | Blocked by V1 |
| V2-A02 | Nested representative artifacts analyze recursively | Artifact graph fixture | Planned |
| V2-A03 | Invalid/unknown/cyclic recipes are rejected before work | Recipe validation tests | Planned |
| V2-A04 | Dispatch is deterministic | Repeated fixture comparison | Planned |
| V2-A05 | Time/file/byte/depth/request/process limits hold | Exhaustion tests | Planned |
| V2-A06 | Worker and subprocess concurrency is bounded | Peak concurrency test | Planned |
| V2-A07 | Workflow/checkpoint state persists | SQLite integration test | Planned |
| V2-A08 | Only safe operations resume | Interruption/resume matrix | Planned |
| V2-A09 | Python emits validated JSONL | Protocol compatibility suite | Planned |
| V2-A10 | Python cannot access SQLite | Sandbox/access test | Planned |
| V2-A11 | Python failures remain isolated | Crash/malformed/flood tests | Planned |
| V2-A12 | Advanced reverse works on suitable fixture | Backend-specific test | Planned |
| V2-A13 | Advanced pwn works in sandboxed local fixture | Backend/sandbox test | Planned |
| V2-A14 | Scoped active web checks work locally | Local target suite | Planned |
| V2-A15 | Registered exploitation succeeds on controlled fixture | Local exploit validator test | Planned |
| V2-A16 | Out-of-scope targets are rejected at every boundary | Scope escape suite | Planned |
| V2-A17 | Explicit named overrides work and are audited | Config/session record tests | Planned |
| V2-A18 | Dynamic executable work requires verified isolation | Negative capability tests | Planned |
| V2-A19 | Dashboard handles multiple workers | TUI model/PTY tests | Planned |
| V2-A20 | Findings survive interruption | Kill/reopen integration test | Planned |
| V2-A21 | High event rate remains bounded without losing findings | Stress test/benchmark | Planned |
| V2-A22 | All automated suites pass | Release verification record | Planned |
| V2-A23 | Documentation reflects actual behavior | Reconciliation review | Planned |

## Evidence update rule

When implementation begins, add `Source` and `Tests` columns or links for each item. A criterion becomes **Complete** only when its evidence was executed in a relevant environment. Skipped tests, compilation, or code inspection alone do not satisfy runtime criteria.

## Milestone report template

Each release report states milestone/version, implemented modules and commands, dependencies and migrations, exact test commands/results/skips, known limitations, security restrictions, deferred features, and exact build/run instructions. It distinguishes complete, partial, and unimplemented features.
