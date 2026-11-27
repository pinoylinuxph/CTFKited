# Event and result contracts

## 1. Versioning

All serialized events contain `schema_version`. V1 begins at version `1`. Readers reject unsupported major/schema versions instead of guessing. Additive optional fields are allowed within a version; changing meaning or removing a field requires a new version and migration strategy.

## 2. Event envelope

```json
{
  "schema_version": 1,
  "sequence": 42,
  "type": "finding",
  "timestamp": "2026-11-27T12:00:00.123456Z",
  "session_id": "01J...",
  "task_id": "01J...",
  "analyzer_id": "forensic",
  "message": "Embedded ZIP signature found",
  "payload": {}
}
```

Sequence numbers are monotonically increasing within a session and assigned by Go. Timestamps are UTC RFC 3339 with subsecond precision. IDs are opaque and must not encode untrusted paths.

## 3. Event types

| Type | Reliability | Purpose |
|---|---|---|
| `started` | Required | Session/task/analyzer lifecycle start |
| `progress` | Coalescible | Current bounded operation or count |
| `metric` | Coalescible | Named counter/gauge update |
| `finding` | Required | Standardized finding record |
| `warning` | Required | Reduced capability or recoverable problem |
| `error` | Required | Structured failure or partial-analysis cause |
| `artifact` | Required | New artifact reference and provenance |
| `heartbeat` | Coalescible | Liveness for long operations |
| `completed` | Required | Terminal successful/partial state |
| `failed` | Required | Terminal failed state and primary structured cause |
| `cancelled` | Required | Terminal cancellation state and reason |

Progress percentages are allowed only when a measurable denominator exists. Open-ended work reports counts, stage, and elapsed time.

Each task and session produces exactly one engine-owned terminal lifecycle event: `completed`, `failed`, or `cancelled`. Nonterminal `error` events describe structured failure or partial-analysis causes but never substitute for the terminal lifecycle event. A `completed` event carries either the `completed` or `partial` state; a `failed` event carries the `failed` state; and a `cancelled` event carries the `cancelled` state.

## 4. Finding model

Required fields:

- `id`, `session_id`, `analyzer_id`
- `type` and concise `summary`
- `confidence`: `low`, `medium`, or `high`
- `verification_status`: `observed`, `heuristic`, `unverified`, `verified-local`, or `operator-verified`
- `timestamp`
- one or more evidence references where practical

Optional fields include detail, severity, source artifact, suggested next action, relevant address/offset, and tool execution reference.

Evidence references identify their kind (`artifact`, `byte-range`, `HTTP-response`, `tool-log`, `transformation`, or `database-record`), immutable reference or hash, method, and location.

## 5. Artifact model

An artifact record contains ID, session, parent artifact if any, filesystem path, SHA-256, byte size, media type/classification, producing operation, relationship, and creation timestamp.

The database stores metadata, not large artifact bytes. A report consumer must verify the referenced file hash before treating it as unchanged evidence.

## 6. Flag candidate model

```json
{
  "value": "flag{example_only}",
  "source_artifact": "artifact-id",
  "source_location": "decoded HTTP object 3",
  "transformation_history": ["base64"],
  "confidence": "medium",
  "verification_status": "unverified",
  "evidence_refs": ["finding-id"]
}
```

Deduplication uses a normalized value within a session while retaining all provenance links. The original matched bytes are preserved. Candidate correlation may increase confidence but cannot change verification to accepted/solved.

## 7. Completion states

Tasks and sessions use explicit states: `pending`, `running`, `completed`, `partial`, `failed`, and `cancelled`. V2 adds `retry-wait` and `checkpointed` for workflow tasks.

A partial result contains valid persisted evidence plus structured causes. Optional-tool failure commonly produces `partial`; invalid primary input commonly produces `failed`.

## 8. Error taxonomy

Errors include a stable kind, operation, safe user message, wrapped technical cause, and optional retryability:

- `invalid_input`
- `unsupported_input`
- `missing_dependency`
- `scope_violation`
- `sandbox_unavailable`
- `timeout`
- `cancelled`
- `tool_execution`
- `parser`
- `database`
- `partial_analysis`
- `internal`

CLI exit codes map from error kind in one location and are documented in [CLI reference](cli-reference.md).
