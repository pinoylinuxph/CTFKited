CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    analyzer_id TEXT NOT NULL,
    command TEXT NOT NULL,
    target_description TEXT NOT NULL,
    mode TEXT NOT NULL,
    state TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    output_directory TEXT NOT NULL,
    app_version TEXT NOT NULL,
    host_platform TEXT NOT NULL,
    parameters_json TEXT NOT NULL
);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    analyzer_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    state TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    started_at TEXT NOT NULL,
    ended_at TEXT,
    error_kind TEXT,
    error_message TEXT,
    cancellation_reason TEXT
);

CREATE TABLE analyzers (
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    analyzer_id TEXT NOT NULL,
    version TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    configuration_schema_json TEXT NOT NULL,
    PRIMARY KEY (session_id, analyzer_id)
);

CREATE TABLE artifacts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    parent_artifact_id TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
    relative_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    media_type TEXT NOT NULL,
    classification TEXT NOT NULL,
    producing_operation TEXT NOT NULL,
    relationship TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    UNIQUE (session_id, relative_path)
);

CREATE TABLE tool_executions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    adapter TEXT NOT NULL,
    tool TEXT NOT NULL,
    version TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    exit_status INTEGER,
    truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    stdout_log_path TEXT,
    stderr_log_path TEXT,
    sandbox_profile TEXT NOT NULL,
    error_kind TEXT,
    error_message TEXT
);

CREATE TABLE events (
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    event_type TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (session_id, sequence)
);

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    analyzer_id TEXT NOT NULL,
    type TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail TEXT NOT NULL,
    severity TEXT,
    source_artifact_id TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
    suggested_action TEXT,
    location TEXT,
    tool_execution_id TEXT REFERENCES tool_executions(id) ON DELETE SET NULL,
    confidence TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);

CREATE TABLE flag_candidates (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    normalized_value TEXT NOT NULL,
    original_value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    confidence TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    provenance_json TEXT NOT NULL
);

CREATE TABLE flag_candidate_evidence (
    candidate_id TEXT NOT NULL REFERENCES flag_candidates(id) ON DELETE CASCADE,
    evidence_kind TEXT NOT NULL,
    evidence_reference TEXT NOT NULL,
    method TEXT NOT NULL,
    location TEXT NOT NULL,
    PRIMARY KEY (candidate_id, evidence_kind, evidence_reference, method, location)
);

CREATE TABLE configuration_snapshots (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    effective_config_json TEXT NOT NULL,
    config_sha256 TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE INDEX idx_tasks_session ON tasks (session_id, started_at);
CREATE INDEX idx_analyzers_session ON analyzers (session_id);
CREATE INDEX idx_events_session_time ON events (session_id, occurred_at);
CREATE INDEX idx_findings_session_time ON findings (session_id, timestamp);
CREATE INDEX idx_artifacts_session_time ON artifacts (session_id, timestamp);
CREATE INDEX idx_flags_session_seen ON flag_candidates (session_id, last_seen);
CREATE INDEX idx_tool_executions_session_time ON tool_executions (session_id, started_at);
