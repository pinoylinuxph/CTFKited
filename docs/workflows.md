# V2 workflow engine

## 1. Purpose

The Go workflow engine coordinates existing analyzers and registered typed operations. It does not interpret recipes as code and does not expose a generic shell step.

## 2. Recipe model

```toml
[recipe]
name = "forensic-deep"
category = "forensic"
version = 1

[[steps]]
id = "identify"
operation = "artifact.identify"

[[steps]]
id = "extract"
operation = "archive.extract-safe"
depends_on = ["identify"]
when = "identify.classification == 'archive'"

[[steps]]
id = "children"
operation = "artifact.analyze-children"
depends_on = ["extract"]

[limits]
max_depth = 3
max_files = 100
max_total_bytes = 104857600
timeout_seconds = 120
workers = 4
```

Conditions use a small declarative expression grammar over typed prior results. Unknown fields, operations, cycles, invalid dependency references, and limits above hard ceilings are rejected before execution.

## 3. Operation registry

Each operation declares input/output types, risk class, modes, idempotency/resume policy, capabilities, default limits, and validation. Only registered operations can run.

Risk classes are `read-only`, `filesystem-write`, `dynamic-local`, `network-active`, and `exploit`. Mode, scope, sandbox, and approval checks derive from risk class and cannot be overridden by a recipe.

## 4. Scheduling

The engine validates the DAG, records it, and schedules ready steps through bounded worker pools. It enforces global/session/task deadlines plus semaphores for workers, subprocesses, and network requests.

Cancellation stops new scheduling, propagates context cancellation, terminates owned subprocess groups, persists terminal state, and preserves completed evidence.

Retries require a retryable error kind and operation policy. Side-effecting operations default to no automatic retry.

## 5. Recursive artifacts

Every artifact is content-classified, hashed, and keyed by `(hash, analysis-context)`. Parent-child edges record producing task, relationship, transformation history, and dispatch reason.

Budget tokens cover depth, file count, total bytes, output bytes, candidates, time, and workers. Cycle detection and hash deduplication occur before dispatch. Identical content is not reprocessed unless a materially different operation/context is documented.

## 6. Cross-category dispatch

Allowed examples include forensics to crypto/reverse, reverse to crypto, web to crypto, and pwn to deeper reverse inspection. Dispatch produces an auditable event and never escalates risk: classification alone cannot trigger binary execution or active networking.

## 7. Checkpoints and resume

After each resumable step transition, SQLite stores operation version, validated input references, completed output references, retry state, and next-ready set. Resume verifies artifact hashes, recipe hash, operation compatibility, scope, and current approvals.

Exploit or otherwise side-effecting steps require renewed approval and are never silently repeated.

## 8. Registered exploitation recipes

An exploitation recipe declares target type, prerequisites, payload builder, bounded execution, success validator, evidence collector, scope requirements, and risk/approval fields. A successful process exit is insufficient; the validator must match explicit evidence.

Recipes cannot target discovered unrelated infrastructure. Scoreboards, other teams, and CTF platforms remain out of scope unless explicitly and legitimately authorized as the challenge target.
