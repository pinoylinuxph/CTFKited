# Database and persistence

## 1. Storage policy

SQLite is mandatory from V1. It stores structured metadata and evidence indexes; the filesystem stores large source inputs, recovered artifacts, PCAPs, binaries, and raw logs.

The default database follows XDG data conventions. The parent directory is private. SQLite opens in WAL mode, enables foreign keys, uses a configurable busy timeout, and centralizes access in the Go storage package.

Python workers never read or write the database.

## 2. Migration policy

Migrations are ordered, immutable SQL resources embedded in the binary. Initialization runs them transactionally under an application-level migration lock. `schema_migrations` records version, checksum, and application timestamp.

Changing an applied migration is forbidden. A new migration must be forward-compatible with supported reports and tested from an empty database and every supported prior schema version.

## 3. V1 entities

### `sessions`

Stores identity, analyzer/command, normalized target description, mode, state, start/end timestamps, output directory, application version, host platform, and sanitized parameter JSON.

### `tasks`

Stores task identity, parent session, analyzer/operation, state, attempt, timing, structured error kind/message, and cancellation reason.

### `analyzers`

Snapshots analyzer ID, version, capabilities, and configuration schema used by a session.

### `events`

Stores important, non-coalescible events. The full JSONL stream remains on disk. Primary key is `(session_id, sequence)`.

### `findings`

Stores standardized finding fields and evidence JSON. Evidence references use stable artifact/tool execution IDs rather than embedding large output.

### `artifacts`

Stores path, hash, size, media type, parent, producing task, and relationship. Paths are relative to the session directory where possible.

### `flag_candidates`

Stores normalized candidate identity, original value, first/last seen, confidence, verification status, and provenance. A join table supports multiple evidence references.

### `tool_executions`

Stores adapter/tool/version, sanitized arguments, timestamps, exit status, truncation, stdout/stderr log paths, sandbox profile, and structured error.

### `configuration_snapshots`

Stores the effective redacted configuration and its hash for reproduction.

## 4. V2 entities

V2 adds workflow definitions/runs, typed steps, dependencies, checkpoints, retry state, artifact dispatch edges, cancellation history, and exploitation approvals. Checkpoints contain operation-owned versioned state, not arbitrary Go gob data.

Side-effecting steps record an idempotency classification. Resume logic selects only operations explicitly marked safe to resume.

## 5. Transaction boundaries

- Session creation, initial task, analyzer snapshot, and configuration snapshot commit together.
- A finding and its evidence/provenance links commit together.
- Artifact metadata commits only after the file is closed, hashed, and atomically placed.
- Terminal task/session state commits with its final structured error.
- Batch important events for throughput, but flush findings, artifacts, errors, and lifecycle transitions promptly.

If presentation disconnects, persistence continues. If persistence fails, the engine emits an error to disk/stderr and does not claim a successful durable session.

## 6. Deletion and retention

Session deletion requires explicit confirmation. The implementation should support database-only deletion and full session deletion as distinct, clearly named operations. Full deletion resolves the exact private session path, verifies it is beneath the configured results root, and uses a recoverable mechanism where practical.

No cleanup routine may recursively target an unresolved environment variable, home directory, filesystem root, or workspace root.

## 7. Queries required by the CLI

The storage API must support session list/show, task and event pagination, finding/flag queries, artifact listing, report reconstruction, manual candidate verification, and V2 resumable-workflow lookup. Queries are context-aware and do not expose raw SQL outside the storage package.
