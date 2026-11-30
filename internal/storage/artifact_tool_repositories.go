package storage

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxToolArgumentsJSONBytes = 64 * 1024
	maxToolPathBytes          = 4096
	maxJSONSanitizeDepth      = 32
)

var repositorySensitivePattern = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b(\s*[:=]\s*)([^;\r\n,]+)`)
var repositorySensitiveKeyPattern = regexp.MustCompile(`(?i)^(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)$`)

// ArtifactRecord is the storage representation of one accepted artifact.
// The artifact bytes and their placement are owned by the filesystem writer;
// this repository stores only validated metadata and relationships.
type ArtifactRecord struct {
	Artifact core.Artifact
}

// ToolExecutionRecord is the bounded metadata for one controlled tool run.
// Raw stdout/stderr and environment values remain outside SQLite.
type ToolExecutionRecord struct {
	ID             core.ToolExecutionID
	SessionID      core.SessionID
	TaskID         core.TaskID
	Adapter        string
	Tool           string
	Version        string
	ArgumentsJSON  []byte
	StartedAt      time.Time
	EndedAt        *time.Time
	ExitStatus     *int
	Truncated      bool
	StdoutLogPath  string
	StderrLogPath  string
	SandboxProfile string
	ErrorKind      core.Kind
	ErrorMessage   string
}

// ToolExecutionCompletion contains the immutable run outcome written once
// after a started tool execution finishes.
type ToolExecutionCompletion struct {
	EndedAt      time.Time
	ExitStatus   int
	Truncated    bool
	ErrorKind    core.Kind
	ErrorMessage string
}

// ArtifactRepository owns artifact metadata persistence over an opened and
// migrated SQLite database. It does not read or mutate artifact files.
type ArtifactRepository struct {
	db                *sql.DB
	commitTransaction func(*sql.Tx) error
}

// ToolExecutionRepository owns controlled tool metadata persistence over an
// opened and migrated SQLite database. It does not execute or inspect tools.
type ToolExecutionRepository struct {
	db                *sql.DB
	commitTransaction func(*sql.Tx) error
}

// NewArtifactRepository constructs an artifact repository over an accepted
// storage handle. It does not open a database or run migrations.
func NewArtifactRepository(db *sql.DB) (*ArtifactRepository, error) {
	if db == nil {
		return nil, repositoryInvalid("create artifact repository", "database handle is required")
	}
	return &ArtifactRepository{
		db: db,
		commitTransaction: func(tx *sql.Tx) error {
			return tx.Commit()
		},
	}, nil
}

// NewToolExecutionRepository constructs a tool metadata repository over an
// accepted storage handle. It does not open a database or run migrations.
func NewToolExecutionRepository(db *sql.DB) (*ToolExecutionRepository, error) {
	if db == nil {
		return nil, repositoryInvalid("create tool execution repository", "database handle is required")
	}
	return &ToolExecutionRepository{
		db: db,
		commitTransaction: func(tx *sql.Tx) error {
			return tx.Commit()
		},
	}, nil
}

// Create persists metadata after the caller has atomically placed and hashed
// the contained artifact file.
func (repository *ArtifactRepository) Create(ctx context.Context, record ArtifactRecord) error {
	if err := repository.validate("create artifact", ctx); err != nil {
		return err
	}
	if err := validateArtifactRecord(record); err != nil {
		return err
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return contextOrDatabaseError("create artifact", err)
	}
	committed := false
	defer rollbackRepositoryTx(ctx, tx, &committed)
	if err := validateTaskInTransaction(ctx, tx, record.Artifact.SessionID, record.Artifact.TaskID, "create artifact"); err != nil {
		return err
	}
	if !record.Artifact.ParentArtifactID.IsZero() {
		if record.Artifact.ParentArtifactID == record.Artifact.ID {
			return repositoryInvalid("create artifact", "artifact cannot be its own parent")
		}
		if err := validateArtifactParentInTransaction(ctx, tx, record.Artifact.SessionID, record.Artifact.ParentArtifactID, "create artifact"); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO artifacts
        (id, session_id, task_id, parent_artifact_id, relative_path, sha256,
         size_bytes, media_type, classification, producing_operation,
         relationship, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(record.Artifact.ID), string(record.Artifact.SessionID), string(record.Artifact.TaskID),
		nullableRepositoryString(string(record.Artifact.ParentArtifactID)), record.Artifact.RelativePath,
		record.Artifact.SHA256, record.Artifact.SizeBytes, record.Artifact.MediaType,
		record.Artifact.Classification, record.Artifact.ProducingOperation, record.Artifact.Relationship,
		formatRepositoryTime(record.Artifact.Timestamp))
	if err != nil {
		return contextOrDatabaseError("create artifact", err)
	}
	commitTransaction := repository.commitTransaction
	if commitTransaction == nil {
		commitTransaction = func(transaction *sql.Tx) error {
			return transaction.Commit()
		}
	}
	if err := commitTransaction(tx); err != nil {
		return contextOrDatabaseError("create artifact", err)
	}
	committed = true
	return nil
}

// Get returns one artifact metadata record by opaque ID.
func (repository *ArtifactRepository) Get(ctx context.Context, id core.ArtifactID) (ArtifactRecord, error) {
	if err := repository.validate("read artifact", ctx); err != nil {
		return ArtifactRecord{}, err
	}
	if err := validateRepositoryID(string(id), "artifact ID"); err != nil {
		return ArtifactRecord{}, err
	}
	row := repository.db.QueryRowContext(ctx, artifactSelect+" WHERE id = ?", string(id))
	record, err := scanArtifactRecord(row)
	if err != nil {
		return ArtifactRecord{}, repositoryScanError("read artifact", err)
	}
	return record, nil
}

// List returns artifacts for one session in deterministic creation-time/ID
// order and never reads artifact bytes.
func (repository *ArtifactRepository) List(ctx context.Context, sessionID core.SessionID, limit int) ([]ArtifactRecord, error) {
	if err := repository.validate("list artifacts", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, artifactSelect+" WHERE session_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?", string(sessionID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list artifacts", err)
	}
	defer rows.Close()
	return scanArtifactRows(rows, "list artifacts")
}

// ListForTask returns artifacts for one task in deterministic order.
func (repository *ArtifactRepository) ListForTask(ctx context.Context, taskID core.TaskID, limit int) ([]ArtifactRecord, error) {
	if err := repository.validate("list task artifacts", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(taskID), "task ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, artifactSelect+" WHERE task_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?", string(taskID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list task artifacts", err)
	}
	defer rows.Close()
	return scanArtifactRows(rows, "list task artifacts")
}

// ListChildren returns direct children of a session-scoped parent artifact.
func (repository *ArtifactRepository) ListChildren(ctx context.Context, sessionID core.SessionID, parentID core.ArtifactID, limit int) ([]ArtifactRecord, error) {
	if err := repository.validate("list artifact children", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(parentID), "parent artifact ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, artifactSelect+" WHERE session_id = ? AND parent_artifact_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?", string(sessionID), string(parentID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list artifact children", err)
	}
	defer rows.Close()
	return scanArtifactRows(rows, "list artifact children")
}

// Start persists a newly started tool execution. EndedAt and ExitStatus must
// be unset; Complete supplies the one-way terminal update.
func (repository *ToolExecutionRepository) Start(ctx context.Context, record ToolExecutionRecord) error {
	if err := repository.validate("start tool execution", ctx); err != nil {
		return err
	}
	sanitized, err := sanitizeToolExecutionRecord(record)
	if err != nil {
		return err
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return contextOrDatabaseError("start tool execution", err)
	}
	committed := false
	defer rollbackRepositoryTx(ctx, tx, &committed)
	if err := validateTaskInTransaction(ctx, tx, record.SessionID, record.TaskID, "start tool execution"); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO tool_executions
        (id, session_id, task_id, adapter, tool, version, arguments_json,
         started_at, ended_at, exit_status, truncated, stdout_log_path,
         stderr_log_path, sandbox_profile, error_kind, error_message)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(sanitized.ID), string(sanitized.SessionID), string(sanitized.TaskID), sanitized.Adapter,
		sanitized.Tool, sanitized.Version, string(sanitized.ArgumentsJSON), formatRepositoryTime(sanitized.StartedAt),
		nullableRepositoryTime(sanitized.EndedAt), nullableInt(sanitized.ExitStatus), boolToSQLite(sanitized.Truncated),
		nullableRepositoryString(sanitized.StdoutLogPath), nullableRepositoryString(sanitized.StderrLogPath),
		sanitized.SandboxProfile, nullableRepositoryString(string(sanitized.ErrorKind)), nullableRepositoryString(sanitized.ErrorMessage))
	if err != nil {
		return contextOrDatabaseError("start tool execution", err)
	}
	commitTransaction := repository.commitTransaction
	if commitTransaction == nil {
		commitTransaction = func(transaction *sql.Tx) error {
			return transaction.Commit()
		}
	}
	if err := commitTransaction(tx); err != nil {
		return contextOrDatabaseError("start tool execution", err)
	}
	committed = true
	return nil
}

// Complete records the terminal outcome of one active tool execution. A
// record can be finalized only once; adapter identity and log references are
// immutable after Start.
func (repository *ToolExecutionRepository) Complete(ctx context.Context, id core.ToolExecutionID, completion ToolExecutionCompletion) error {
	if err := repository.validate("complete tool execution", ctx); err != nil {
		return err
	}
	if err := validateRepositoryID(string(id), "tool execution ID"); err != nil {
		return err
	}
	if err := validateToolExecutionCompletion(completion); err != nil {
		return err
	}
	completion.ErrorMessage = sanitizeRepositoryText(completion.ErrorMessage)
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return contextOrDatabaseError("complete tool execution", err)
	}
	committed := false
	defer rollbackRepositoryTx(ctx, tx, &committed)
	var startedAt string
	var endedAt, stdoutPath, stderrPath sql.NullString
	var exitStatus sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT started_at, ended_at, exit_status, stdout_log_path, stderr_log_path
        FROM tool_executions WHERE id = ?`, string(id)).Scan(&startedAt, &endedAt, &exitStatus, &stdoutPath, &stderrPath); err != nil {
		return repositoryScanError("complete tool execution", err)
	}
	started, err := parseRepositoryTime(startedAt)
	if err != nil {
		return repositoryInvalid("complete tool execution", "stored tool start time is invalid")
	}
	if endedAt.Valid || exitStatus.Valid {
		return repositoryInvalid("complete tool execution", "tool execution is already finalized")
	}
	if completion.EndedAt.Before(started) {
		return repositoryInvalid("complete tool execution", "tool end time precedes start time")
	}
	if stdoutPath.Valid && stdoutPath.String == "" || stderrPath.Valid && stderrPath.String == "" {
		return repositoryInvalid("complete tool execution", "stored log path is invalid")
	}
	_, err = tx.ExecContext(ctx, `UPDATE tool_executions
        SET ended_at = ?, exit_status = ?, truncated = ?, error_kind = ?, error_message = ?
        WHERE id = ? AND ended_at IS NULL AND exit_status IS NULL`,
		formatRepositoryTime(completion.EndedAt), completion.ExitStatus, boolToSQLite(completion.Truncated),
		nullableRepositoryString(string(completion.ErrorKind)), nullableRepositoryString(completion.ErrorMessage), string(id))
	if err != nil {
		return contextOrDatabaseError("complete tool execution", err)
	}
	commitTransaction := repository.commitTransaction
	if commitTransaction == nil {
		commitTransaction = func(transaction *sql.Tx) error {
			return transaction.Commit()
		}
	}
	if err := commitTransaction(tx); err != nil {
		return contextOrDatabaseError("complete tool execution", err)
	}
	committed = true
	return nil
}

// Get returns one tool-execution metadata record.
func (repository *ToolExecutionRepository) Get(ctx context.Context, id core.ToolExecutionID) (ToolExecutionRecord, error) {
	if err := repository.validate("read tool execution", ctx); err != nil {
		return ToolExecutionRecord{}, err
	}
	if err := validateRepositoryID(string(id), "tool execution ID"); err != nil {
		return ToolExecutionRecord{}, err
	}
	row := repository.db.QueryRowContext(ctx, toolExecutionSelect+" WHERE id = ?", string(id))
	record, err := scanToolExecutionRecord(row)
	if err != nil {
		return ToolExecutionRecord{}, repositoryScanError("read tool execution", err)
	}
	return record, nil
}

// List returns tool executions for one session in deterministic start-time/ID
// order.
func (repository *ToolExecutionRepository) List(ctx context.Context, sessionID core.SessionID, limit int) ([]ToolExecutionRecord, error) {
	if err := repository.validate("list tool executions", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, toolExecutionSelect+" WHERE session_id = ? ORDER BY started_at ASC, id ASC LIMIT ?", string(sessionID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list tool executions", err)
	}
	defer rows.Close()
	return scanToolExecutionRows(rows, "list tool executions")
}

// ListForTask returns tool executions for one task in deterministic order.
func (repository *ToolExecutionRepository) ListForTask(ctx context.Context, taskID core.TaskID, limit int) ([]ToolExecutionRecord, error) {
	if err := repository.validate("list task tool executions", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(taskID), "task ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, toolExecutionSelect+" WHERE task_id = ? ORDER BY started_at ASC, id ASC LIMIT ?", string(taskID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list task tool executions", err)
	}
	defer rows.Close()
	return scanToolExecutionRows(rows, "list task tool executions")
}

const artifactSelect = `SELECT id, session_id, task_id, parent_artifact_id, relative_path,
    sha256, size_bytes, media_type, classification, producing_operation,
    relationship, timestamp FROM artifacts`

const toolExecutionSelect = `SELECT id, session_id, task_id, adapter, tool, version,
    arguments_json, started_at, ended_at, exit_status, truncated, stdout_log_path,
    stderr_log_path, sandbox_profile, error_kind, error_message FROM tool_executions`

func (repository *ArtifactRepository) validate(operation string, ctx context.Context) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid(operation, "artifact repository is unavailable")
	}
	return validateRepositoryContext(operation, ctx)
}

func (repository *ToolExecutionRepository) validate(operation string, ctx context.Context) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid(operation, "tool execution repository is unavailable")
	}
	return validateRepositoryContext(operation, ctx)
}

func validateArtifactRecord(record ArtifactRecord) error {
	artifact := record.Artifact
	if err := validateRepositoryID(string(artifact.ID), "artifact ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(artifact.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(artifact.TaskID), "task ID"); err != nil {
		return err
	}
	if !artifact.ParentArtifactID.IsZero() {
		if err := validateRepositoryID(string(artifact.ParentArtifactID), "parent artifact ID"); err != nil {
			return err
		}
	}
	if err := validateRelativeRepositoryPath(artifact.RelativePath, "artifact relative path", false); err != nil {
		return err
	}
	if err := validateSHA256(artifact.SHA256); err != nil {
		return err
	}
	if artifact.SizeBytes < 0 {
		return repositoryInvalid("create artifact", "artifact size cannot be negative")
	}
	for _, value := range []struct {
		label string
		value string
	}{
		{"artifact media type", artifact.MediaType},
		{"artifact classification", artifact.Classification},
		{"artifact producing operation", artifact.ProducingOperation},
		{"artifact relationship", artifact.Relationship},
	} {
		if err := validateRepositoryText(value.value, value.label, false); err != nil {
			return err
		}
	}
	return validateRepositoryTime(artifact.Timestamp, "artifact timestamp")
}

func sanitizeToolExecutionRecord(record ToolExecutionRecord) (ToolExecutionRecord, error) {
	clone := cloneToolExecutionRecord(record)
	arguments, err := sanitizeToolArguments(clone.ArgumentsJSON)
	if err != nil {
		return ToolExecutionRecord{}, err
	}
	clone.ArgumentsJSON = arguments
	clone.ErrorMessage = sanitizeRepositoryText(clone.ErrorMessage)
	if err := validateToolExecutionRecord(clone, true); err != nil {
		return ToolExecutionRecord{}, err
	}
	return clone, nil
}

func validateToolExecutionRecord(record ToolExecutionRecord, activeOnly bool) error {
	if err := validateRepositoryID(string(record.ID), "tool execution ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.TaskID), "task ID"); err != nil {
		return err
	}
	for _, value := range []struct {
		label string
		value string
	}{
		{"tool adapter", record.Adapter},
		{"tool name", record.Tool},
		{"tool version", record.Version},
		{"sandbox profile", record.SandboxProfile},
	} {
		if err := validateRepositoryText(value.value, value.label, false); err != nil {
			return err
		}
	}
	if len(record.ArgumentsJSON) == 0 || len(record.ArgumentsJSON) > maxToolArgumentsJSONBytes || !json.Valid(record.ArgumentsJSON) {
		return repositoryInvalid("validate tool execution", "tool arguments JSON is invalid or too large")
	}
	var decodedArguments any
	if err := json.Unmarshal(record.ArgumentsJSON, &decodedArguments); err != nil {
		return repositoryInvalid("validate tool execution", "tool arguments JSON is invalid")
	}
	switch decodedArguments.(type) {
	case []any, map[string]any:
	default:
		return repositoryInvalid("validate tool execution", "tool arguments JSON must be an array or object")
	}
	if err := validateRepositoryTime(record.StartedAt, "tool start time"); err != nil {
		return err
	}
	if err := validateRelativeRepositoryPath(record.StdoutLogPath, "stdout log path", true); err != nil {
		return err
	}
	if err := validateRelativeRepositoryPath(record.StderrLogPath, "stderr log path", true); err != nil {
		return err
	}
	if record.ErrorKind != "" && !core.IsKnownKind(record.ErrorKind) {
		return repositoryInvalid("validate tool execution", "tool error kind is unknown")
	}
	if err := validateRepositoryText(record.ErrorMessage, "tool error message", true); err != nil {
		return err
	}
	if activeOnly {
		if record.EndedAt != nil || record.ExitStatus != nil || record.Truncated {
			return repositoryInvalid("start tool execution", "new tool execution must be active")
		}
		return nil
	}
	if record.EndedAt == nil || record.ExitStatus == nil {
		return repositoryInvalid("validate tool execution", "finalized tool execution requires end time and exit status")
	}
	if record.EndedAt.Before(record.StartedAt) {
		return repositoryInvalid("validate tool execution", "tool end time precedes start time")
	}
	return nil
}

func validateToolExecutionCompletion(completion ToolExecutionCompletion) error {
	if err := validateRepositoryTime(completion.EndedAt, "tool end time"); err != nil {
		return err
	}
	if completion.ErrorKind != "" && !core.IsKnownKind(completion.ErrorKind) {
		return repositoryInvalid("complete tool execution", "tool error kind is unknown")
	}
	return validateRepositoryText(completion.ErrorMessage, "tool error message", true)
}

func validateTaskInTransaction(ctx context.Context, tx *sql.Tx, sessionID core.SessionID, taskID core.TaskID, operation string) error {
	var storedSession string
	if err := tx.QueryRowContext(ctx, "SELECT session_id FROM tasks WHERE id = ?", string(taskID)).Scan(&storedSession); err != nil {
		return repositoryScanError(operation, err)
	}
	if storedSession != string(sessionID) {
		return repositoryInvalid(operation, "task belongs to another session")
	}
	return nil
}

func validateArtifactParentInTransaction(ctx context.Context, tx *sql.Tx, sessionID core.SessionID, parentID core.ArtifactID, operation string) error {
	var storedSession string
	if err := tx.QueryRowContext(ctx, "SELECT session_id FROM artifacts WHERE id = ?", string(parentID)).Scan(&storedSession); err != nil {
		return repositoryScanError(operation, err)
	}
	if storedSession != string(sessionID) {
		return repositoryInvalid(operation, "parent artifact belongs to another session")
	}
	return nil
}

func validateRelativeRepositoryPath(value, label string, optional bool) error {
	if optional && value == "" {
		return nil
	}
	if value == "" || len(value) > maxToolPathBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 || strings.HasPrefix(value, "/") || strings.Contains(value, "\\") {
		return repositoryInvalid("validate repository path", label+" is empty, absolute, invalid, or too large")
	}
	cleaned := path.Clean(value)
	if cleaned != value || cleaned == "." || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return repositoryInvalid("validate repository path", label+" escapes its session root")
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return repositoryInvalid("validate repository path", label+" contains an invalid component")
		}
	}
	return nil
}

func validateSHA256(value string) error {
	if len(value) != 64 || value != strings.ToLower(value) {
		return repositoryInvalid("create artifact", "artifact SHA-256 must be lower-case hexadecimal")
	}
	if _, err := hex.DecodeString(value); err != nil {
		return repositoryInvalid("create artifact", "artifact SHA-256 is invalid")
	}
	return nil
}

func sanitizeToolArguments(value []byte) ([]byte, error) {
	if len(value) == 0 || len(value) > maxToolArgumentsJSONBytes || !json.Valid(value) {
		return nil, repositoryInvalid("start tool execution", "tool arguments JSON is invalid or too large")
	}
	var decoded any
	if err := json.Unmarshal(value, &decoded); err != nil {
		return nil, repositoryInvalid("start tool execution", "tool arguments JSON is invalid")
	}
	switch decoded.(type) {
	case []any, map[string]any:
	default:
		return nil, repositoryInvalid("start tool execution", "tool arguments JSON must be an array or object")
	}
	sanitized, err := sanitizeJSONValue(decoded, 0)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(sanitized)
	if err != nil || len(encoded) > maxToolArgumentsJSONBytes {
		return nil, repositoryInvalid("start tool execution", "sanitized tool arguments JSON is invalid or too large")
	}
	return encoded, nil
}

func sanitizeJSONValue(value any, depth int) (any, error) {
	if depth > maxJSONSanitizeDepth {
		return nil, repositoryInvalid("start tool execution", "tool arguments JSON nesting exceeds the supported bound")
	}
	switch typed := value.(type) {
	case string:
		return sanitizeRepositoryText(typed), nil
	case []any:
		for index := range typed {
			cleaned, err := sanitizeJSONValue(typed[index], depth+1)
			if err != nil {
				return nil, err
			}
			typed[index] = cleaned
		}
	case map[string]any:
		for key, item := range typed {
			if repositorySensitiveKeyPattern.MatchString(key) {
				typed[key] = "[REDACTED]"
				continue
			}
			cleaned, err := sanitizeJSONValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			typed[key] = cleaned
		}
	}
	return value, nil
}

func sanitizeRepositoryText(value string) string {
	return repositorySensitivePattern.ReplaceAllString(value, "$1=[REDACTED]")
}

func scanArtifactRecord(scanner repositoryScanner) (ArtifactRecord, error) {
	var record ArtifactRecord
	var id, sessionID, taskID, timestamp string
	var parentID sql.NullString
	if err := scanner.Scan(&id, &sessionID, &taskID, &parentID, &record.Artifact.RelativePath,
		&record.Artifact.SHA256, &record.Artifact.SizeBytes, &record.Artifact.MediaType,
		&record.Artifact.Classification, &record.Artifact.ProducingOperation,
		&record.Artifact.Relationship, &timestamp); err != nil {
		return ArtifactRecord{}, err
	}
	record.Artifact.ID = core.ArtifactID(id)
	record.Artifact.SessionID = core.SessionID(sessionID)
	record.Artifact.TaskID = core.TaskID(taskID)
	if parentID.Valid {
		record.Artifact.ParentArtifactID = core.ArtifactID(parentID.String)
	}
	parsed, err := parseRepositoryTime(timestamp)
	if err != nil {
		return ArtifactRecord{}, err
	}
	record.Artifact.Timestamp = parsed
	if err := validateArtifactRecord(record); err != nil {
		return ArtifactRecord{}, err
	}
	return record, nil
}

func scanArtifactRows(rows *sql.Rows, operation string) ([]ArtifactRecord, error) {
	result := make([]ArtifactRecord, 0)
	for rows.Next() {
		record, err := scanArtifactRecord(rows)
		if err != nil {
			return nil, repositoryScanError(operation, err)
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError(operation, err)
	}
	return result, nil
}

func scanToolExecutionRecord(scanner repositoryScanner) (ToolExecutionRecord, error) {
	var record ToolExecutionRecord
	var id, sessionID, taskID, startedAt string
	var endedAt, stdoutPath, stderrPath, errorKind, errorMessage sql.NullString
	var exitStatus sql.NullInt64
	var truncated int
	if err := scanner.Scan(&id, &sessionID, &taskID, &record.Adapter, &record.Tool, &record.Version,
		&record.ArgumentsJSON, &startedAt, &endedAt, &exitStatus, &truncated, &stdoutPath,
		&stderrPath, &record.SandboxProfile, &errorKind, &errorMessage); err != nil {
		return ToolExecutionRecord{}, err
	}
	record.ID = core.ToolExecutionID(id)
	record.SessionID = core.SessionID(sessionID)
	record.TaskID = core.TaskID(taskID)
	parsed, err := parseRepositoryTime(startedAt)
	if err != nil {
		return ToolExecutionRecord{}, err
	}
	record.StartedAt = parsed
	if endedAt.Valid {
		parsed, err := parseRepositoryTime(endedAt.String)
		if err != nil {
			return ToolExecutionRecord{}, err
		}
		record.EndedAt = &parsed
	}
	if exitStatus.Valid {
		value := int(exitStatus.Int64)
		record.ExitStatus = &value
	}
	if truncated != 0 && truncated != 1 {
		return ToolExecutionRecord{}, repositoryInvalid("read tool execution", "stored truncation flag is invalid")
	}
	record.Truncated = truncated != 0
	if stdoutPath.Valid {
		record.StdoutLogPath = stdoutPath.String
	}
	if stderrPath.Valid {
		record.StderrLogPath = stderrPath.String
	}
	if errorKind.Valid {
		record.ErrorKind = core.Kind(errorKind.String)
	}
	if errorMessage.Valid {
		record.ErrorMessage = errorMessage.String
	}
	if err := validateToolExecutionRecord(record, record.EndedAt == nil && record.ExitStatus == nil); err != nil {
		return ToolExecutionRecord{}, err
	}
	return cloneToolExecutionRecord(record), nil
}

func scanToolExecutionRows(rows *sql.Rows, operation string) ([]ToolExecutionRecord, error) {
	result := make([]ToolExecutionRecord, 0)
	for rows.Next() {
		record, err := scanToolExecutionRecord(rows)
		if err != nil {
			return nil, repositoryScanError(operation, err)
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError(operation, err)
	}
	return result, nil
}

func cloneToolExecutionRecord(record ToolExecutionRecord) ToolExecutionRecord {
	record.ArgumentsJSON = append([]byte(nil), record.ArgumentsJSON...)
	if record.EndedAt != nil {
		endedAt := record.EndedAt.UTC()
		record.EndedAt = &endedAt
	}
	if record.ExitStatus != nil {
		exitStatus := *record.ExitStatus
		record.ExitStatus = &exitStatus
	}
	return record
}

func nullableInt(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

func boolToSQLite(value bool) int {
	if value {
		return 1
	}
	return 0
}
