package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxRepositoryIDBytes   = 256
	maxRepositoryTextBytes = 4096
	maxRepositoryJSONBytes = 1 << 20
	maxAnalyzerJSONBytes   = 256 << 10
	maxRepositoryPageSize  = 1000
)

// SessionRecord is the durable identity and lifecycle metadata for one
// analysis session. ID generation, path resolution, and lifecycle transitions
// belong to callers; this package validates and persists the record.
type SessionRecord struct {
	ID                core.SessionID
	AnalyzerID        core.AnalyzerID
	Command           string
	TargetDescription string
	Mode              core.Mode
	State             core.Status
	StartedAt         time.Time
	EndedAt           *time.Time
	OutputDirectory   string
	AppVersion        string
	HostPlatform      string
	ParametersJSON    []byte
}

// TaskRecord is the durable identity and lifecycle metadata for one session
// task. Technical causes are deliberately not part of the persisted record.
type TaskRecord struct {
	ID                 core.TaskID
	SessionID          core.SessionID
	AnalyzerID         core.AnalyzerID
	Operation          string
	State              core.Status
	Attempt            int
	StartedAt          time.Time
	EndedAt            *time.Time
	ErrorKind          core.Kind
	ErrorMessage       string
	CancellationReason string
}

// AnalyzerSnapshot records the exact analyzer declaration used by a session.
// The JSON values must already be bounded, redacted descriptions.
type AnalyzerSnapshot struct {
	SessionID               core.SessionID
	AnalyzerID              core.AnalyzerID
	Version                 string
	CapabilitiesJSON        []byte
	ConfigurationSchemaJSON []byte
}

// ConfigurationSnapshotInput is the redacted effective configuration captured
// when a session starts. The repository computes its hash from exact bytes.
type ConfigurationSnapshotInput struct {
	SessionID           core.SessionID
	EffectiveConfigJSON []byte
	CapturedAt          time.Time
}

// ConfigurationSnapshot is the persisted configuration snapshot returned by
// the repository, including the exact-byte SHA-256 digest.
type ConfigurationSnapshot struct {
	SessionID           core.SessionID
	EffectiveConfigJSON []byte
	ConfigSHA256        string
	CapturedAt          time.Time
}

// SessionBundle is the atomic session-start input. All records commit
// together, or none of them do.
type SessionBundle struct {
	Session       SessionRecord
	InitialTask   TaskRecord
	Analyzers     []AnalyzerSnapshot
	Configuration ConfigurationSnapshotInput
}

// SessionStateUpdate changes only a session's lifecycle fields. Transition
// authorization remains owned by the execution engine.
type SessionStateUpdate struct {
	ID      core.SessionID
	State   core.Status
	EndedAt *time.Time
}

// TaskStateUpdate changes a task's lifecycle fields and safe structured error
// metadata. It never persists a technical error cause.
type TaskStateUpdate struct {
	ID                 core.TaskID
	State              core.Status
	EndedAt            *time.Time
	ErrorKind          core.Kind
	ErrorMessage       string
	CancellationReason string
}

// SessionRepository owns session-start, task/session lifecycle, and snapshot
// persistence over an already-opened and migrated SQLite database.
type SessionRepository struct {
	db                *sql.DB
	commitTransaction func(*sql.Tx) error
}

// NewSessionRepository constructs a repository over the accepted storage
// handle. It does not open a database, run migrations, or change PRAGMAs.
func NewSessionRepository(db *sql.DB) (*SessionRepository, error) {
	if db == nil {
		return nil, repositoryInvalid("create session repository", "database handle is required")
	}
	return &SessionRepository{
		db: db,
		commitTransaction: func(tx *sql.Tx) error {
			return tx.Commit()
		},
	}, nil
}

// CreateSessionBundle atomically persists the session, initial task, analyzer
// snapshots, and redacted configuration snapshot.
func (repository *SessionRepository) CreateSessionBundle(ctx context.Context, bundle SessionBundle) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid("create session bundle", "session repository is unavailable")
	}
	if ctx == nil {
		return repositoryInvalid("create session bundle", "context is required")
	}
	if err := ctx.Err(); err != nil {
		return contextOrDatabaseError("create session bundle", err)
	}
	if err := validateSessionBundle(bundle); err != nil {
		return err
	}

	configurationHash := sha256.Sum256(bundle.Configuration.EffectiveConfigJSON)
	configurationChecksum := hex.EncodeToString(configurationHash[:])
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return contextOrDatabaseError("create session bundle", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions
        (id, analyzer_id, command, target_description, mode, state, started_at,
         ended_at, output_directory, app_version, host_platform, parameters_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(bundle.Session.ID), string(bundle.Session.AnalyzerID), bundle.Session.Command,
		bundle.Session.TargetDescription, string(bundle.Session.Mode), string(bundle.Session.State),
		formatRepositoryTime(bundle.Session.StartedAt), nullableRepositoryTime(bundle.Session.EndedAt),
		bundle.Session.OutputDirectory, bundle.Session.AppVersion, bundle.Session.HostPlatform,
		string(bundle.Session.ParametersJSON)); err != nil {
		return contextOrDatabaseError("create session record", err)
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO tasks
        (id, session_id, analyzer_id, operation, state, attempt, started_at,
         ended_at, error_kind, error_message, cancellation_reason)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(bundle.InitialTask.ID), string(bundle.InitialTask.SessionID), string(bundle.InitialTask.AnalyzerID),
		bundle.InitialTask.Operation, string(bundle.InitialTask.State), bundle.InitialTask.Attempt,
		formatRepositoryTime(bundle.InitialTask.StartedAt), nullableRepositoryTime(bundle.InitialTask.EndedAt),
		nullableRepositoryString(string(bundle.InitialTask.ErrorKind)), nullableRepositoryString(bundle.InitialTask.ErrorMessage),
		nullableRepositoryString(bundle.InitialTask.CancellationReason)); err != nil {
		return contextOrDatabaseError("create initial task", err)
	}

	for _, analyzer := range bundle.Analyzers {
		if _, err := tx.ExecContext(ctx, `INSERT INTO analyzers
            (session_id, analyzer_id, version, capabilities_json, configuration_schema_json)
            VALUES (?, ?, ?, ?, ?)`,
			string(analyzer.SessionID), string(analyzer.AnalyzerID), analyzer.Version,
			string(analyzer.CapabilitiesJSON), string(analyzer.ConfigurationSchemaJSON)); err != nil {
			return contextOrDatabaseError("create analyzer snapshot", err)
		}
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO configuration_snapshots
        (session_id, effective_config_json, config_sha256, captured_at)
        VALUES (?, ?, ?, ?)`,
		string(bundle.Configuration.SessionID), string(bundle.Configuration.EffectiveConfigJSON),
		configurationChecksum, formatRepositoryTime(bundle.Configuration.CapturedAt)); err != nil {
		return contextOrDatabaseError("create configuration snapshot", err)
	}

	commitTransaction := repository.commitTransaction
	if commitTransaction == nil {
		commitTransaction = func(transaction *sql.Tx) error {
			return transaction.Commit()
		}
	}
	if err := commitTransaction(tx); err != nil {
		return contextOrDatabaseError("commit session bundle", err)
	}
	committed = true
	return nil
}

// UpdateSessionState persists the engine-approved session lifecycle state.
func (repository *SessionRepository) UpdateSessionState(ctx context.Context, update SessionStateUpdate) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid("update session state", "session repository is unavailable")
	}
	if ctx == nil {
		return repositoryInvalid("update session state", "context is required")
	}
	if err := validateSessionStateUpdate(update); err != nil {
		return err
	}
	result, err := repository.db.ExecContext(ctx, `UPDATE sessions SET state = ?, ended_at = ? WHERE id = ?`,
		string(update.State), nullableRepositoryTime(update.EndedAt), string(update.ID))
	if err != nil {
		return contextOrDatabaseError("update session state", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return repositoryDatabase("update session state", err)
	} else if affected != 1 {
		return repositoryNotFound("update session state")
	}
	return nil
}

// UpdateTaskState persists the engine-approved task lifecycle state and safe
// structured error metadata.
func (repository *SessionRepository) UpdateTaskState(ctx context.Context, update TaskStateUpdate) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid("update task state", "session repository is unavailable")
	}
	if ctx == nil {
		return repositoryInvalid("update task state", "context is required")
	}
	if err := validateTaskStateUpdate(update); err != nil {
		return err
	}
	result, err := repository.db.ExecContext(ctx, `UPDATE tasks
        SET state = ?, ended_at = ?, error_kind = ?, error_message = ?, cancellation_reason = ?
        WHERE id = ?`,
		string(update.State), nullableRepositoryTime(update.EndedAt), nullableRepositoryString(string(update.ErrorKind)),
		nullableRepositoryString(update.ErrorMessage), nullableRepositoryString(update.CancellationReason), string(update.ID))
	if err != nil {
		return contextOrDatabaseError("update task state", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return repositoryDatabase("update task state", err)
	} else if affected != 1 {
		return repositoryNotFound("update task state")
	}
	return nil
}

// GetSession returns one session by opaque ID.
func (repository *SessionRepository) GetSession(ctx context.Context, id core.SessionID) (SessionRecord, error) {
	if err := repository.validateRead("read session", ctx); err != nil {
		return SessionRecord{}, err
	}
	if err := validateRepositoryID(string(id), "session ID"); err != nil {
		return SessionRecord{}, err
	}
	row := repository.db.QueryRowContext(ctx, `SELECT id, analyzer_id, command, target_description,
        mode, state, started_at, ended_at, output_directory, app_version, host_platform, parameters_json
        FROM sessions WHERE id = ?`, string(id))
	record, err := scanSession(row)
	if err != nil {
		return SessionRecord{}, repositoryScanError("read session", err)
	}
	return record, nil
}

// ListSessions returns at most limit sessions in deterministic newest-first
// order.
func (repository *SessionRepository) ListSessions(ctx context.Context, limit int) ([]SessionRecord, error) {
	if err := repository.validateRead("list sessions", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, `SELECT id, analyzer_id, command, target_description,
        mode, state, started_at, ended_at, output_directory, app_version, host_platform, parameters_json
        FROM sessions ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, contextOrDatabaseError("list sessions", err)
	}
	defer rows.Close()
	result := make([]SessionRecord, 0)
	for rows.Next() {
		record, err := scanSession(rows)
		if err != nil {
			return nil, repositoryScanError("list sessions", err)
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError("list sessions", err)
	}
	return result, nil
}

// GetTask returns one task by opaque ID.
func (repository *SessionRepository) GetTask(ctx context.Context, id core.TaskID) (TaskRecord, error) {
	if err := repository.validateRead("read task", ctx); err != nil {
		return TaskRecord{}, err
	}
	if err := validateRepositoryID(string(id), "task ID"); err != nil {
		return TaskRecord{}, err
	}
	row := repository.db.QueryRowContext(ctx, `SELECT id, session_id, analyzer_id, operation,
        state, attempt, started_at, ended_at, error_kind, error_message, cancellation_reason
        FROM tasks WHERE id = ?`, string(id))
	record, err := scanTask(row)
	if err != nil {
		return TaskRecord{}, repositoryScanError("read task", err)
	}
	return record, nil
}

// ListTasks returns at most limit tasks for one session in deterministic
// oldest-first order.
func (repository *SessionRepository) ListTasks(ctx context.Context, sessionID core.SessionID, limit int) ([]TaskRecord, error) {
	if err := repository.validateRead("list tasks", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, `SELECT id, session_id, analyzer_id, operation,
        state, attempt, started_at, ended_at, error_kind, error_message, cancellation_reason
        FROM tasks WHERE session_id = ? ORDER BY started_at ASC, id ASC LIMIT ?`, string(sessionID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list tasks", err)
	}
	defer rows.Close()
	result := make([]TaskRecord, 0)
	for rows.Next() {
		record, err := scanTask(rows)
		if err != nil {
			return nil, repositoryScanError("list tasks", err)
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError("list tasks", err)
	}
	return result, nil
}

// ListAnalyzerSnapshots returns analyzer declarations in deterministic ID
// order for one session.
func (repository *SessionRepository) ListAnalyzerSnapshots(ctx context.Context, sessionID core.SessionID) ([]AnalyzerSnapshot, error) {
	if err := repository.validateRead("list analyzer snapshots", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, `SELECT session_id, analyzer_id, version,
        capabilities_json, configuration_schema_json FROM analyzers
        WHERE session_id = ? ORDER BY analyzer_id ASC`, string(sessionID))
	if err != nil {
		return nil, contextOrDatabaseError("list analyzer snapshots", err)
	}
	defer rows.Close()
	result := make([]AnalyzerSnapshot, 0)
	for rows.Next() {
		var record AnalyzerSnapshot
		var sessionID, analyzerID, capabilities, schema string
		if err := rows.Scan(&sessionID, &analyzerID, &record.Version, &capabilities, &schema); err != nil {
			return nil, repositoryScanError("list analyzer snapshots", err)
		}
		record.SessionID = core.SessionID(sessionID)
		record.AnalyzerID = core.AnalyzerID(analyzerID)
		record.CapabilitiesJSON = []byte(capabilities)
		record.ConfigurationSchemaJSON = []byte(schema)
		if err := validateAnalyzerSnapshot(record); err != nil {
			return nil, repositoryScanError("read analyzer snapshot", err)
		}
		result = append(result, cloneAnalyzerSnapshot(record))
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError("list analyzer snapshots", err)
	}
	if len(result) == 0 {
		return nil, repositoryNotFound("list analyzer snapshots")
	}
	return result, nil
}

// GetConfigurationSnapshot returns the effective configuration for one
// session, including its repository-computed exact-byte hash.
func (repository *SessionRepository) GetConfigurationSnapshot(ctx context.Context, sessionID core.SessionID) (ConfigurationSnapshot, error) {
	if err := repository.validateRead("read configuration snapshot", ctx); err != nil {
		return ConfigurationSnapshot{}, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return ConfigurationSnapshot{}, err
	}
	row := repository.db.QueryRowContext(ctx, `SELECT session_id, effective_config_json,
        config_sha256, captured_at FROM configuration_snapshots WHERE session_id = ?`, string(sessionID))
	var record ConfigurationSnapshot
	var storedSessionID, configuration, capturedAt string
	if err := row.Scan(&storedSessionID, &configuration, &record.ConfigSHA256, &capturedAt); err != nil {
		return ConfigurationSnapshot{}, repositoryScanError("read configuration snapshot", err)
	}
	record.SessionID = core.SessionID(storedSessionID)
	record.EffectiveConfigJSON = []byte(configuration)
	parsed, err := parseRepositoryTime(capturedAt)
	if err != nil {
		return ConfigurationSnapshot{}, repositoryScanError("read configuration snapshot", err)
	}
	record.CapturedAt = parsed
	if err := validateConfigurationSnapshot(record); err != nil {
		return ConfigurationSnapshot{}, repositoryScanError("read configuration snapshot", err)
	}
	return cloneConfigurationSnapshot(record), nil
}

func (repository *SessionRepository) validateRead(operation string, ctx context.Context) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid(operation, "session repository is unavailable")
	}
	if ctx == nil {
		return repositoryInvalid(operation, "context is required")
	}
	if err := ctx.Err(); err != nil {
		return contextOrDatabaseError(operation, err)
	}
	return nil
}

func validateSessionBundle(bundle SessionBundle) error {
	if err := validateSessionRecord(bundle.Session); err != nil {
		return err
	}
	if bundle.Session.State != core.StatusPending || bundle.Session.EndedAt != nil {
		return repositoryInvalid("create session bundle", "new session must be pending without an end time")
	}
	if err := validateTaskRecord(bundle.InitialTask); err != nil {
		return err
	}
	if bundle.InitialTask.State != core.StatusPending || bundle.InitialTask.EndedAt != nil {
		return repositoryInvalid("create session bundle", "initial task must be pending without an end time")
	}
	if bundle.InitialTask.SessionID != bundle.Session.ID || bundle.InitialTask.AnalyzerID != bundle.Session.AnalyzerID {
		return repositoryInvalid("create session bundle", "initial task relationship is invalid")
	}
	if len(bundle.Analyzers) == 0 {
		return repositoryInvalid("create session bundle", "at least one analyzer snapshot is required")
	}
	seen := make(map[core.AnalyzerID]struct{}, len(bundle.Analyzers))
	primary := false
	for _, analyzer := range bundle.Analyzers {
		if err := validateAnalyzerSnapshot(analyzer); err != nil {
			return err
		}
		if analyzer.SessionID != bundle.Session.ID {
			return repositoryInvalid("create session bundle", "analyzer snapshot belongs to another session")
		}
		if _, exists := seen[analyzer.AnalyzerID]; exists {
			return repositoryDatabase("create session bundle", errors.New("duplicate analyzer snapshot"))
		}
		seen[analyzer.AnalyzerID] = struct{}{}
		if analyzer.AnalyzerID == bundle.Session.AnalyzerID {
			primary = true
		}
	}
	if !primary {
		return repositoryInvalid("create session bundle", "primary analyzer snapshot is required")
	}
	if err := validateConfigurationInput(bundle.Configuration); err != nil {
		return err
	}
	if bundle.Configuration.SessionID != bundle.Session.ID {
		return repositoryInvalid("create session bundle", "configuration snapshot belongs to another session")
	}
	return nil
}

func validateSessionRecord(record SessionRecord) error {
	if err := validateRepositoryID(string(record.ID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.AnalyzerID), "analyzer ID"); err != nil {
		return err
	}
	for _, value := range []struct {
		label string
		value string
	}{
		{"session command", record.Command},
		{"target description", record.TargetDescription},
		{"output directory", record.OutputDirectory},
		{"application version", record.AppVersion},
		{"host platform", record.HostPlatform},
	} {
		if err := validateRepositoryText(value.value, value.label, false); err != nil {
			return err
		}
	}
	if !core.IsKnownMode(record.Mode) {
		return repositoryInvalid("create session record", "session mode is unknown")
	}
	if !core.IsKnownStatus(record.State) {
		return repositoryInvalid("create session record", "session state is unknown")
	}
	if err := validateRepositoryTime(record.StartedAt, "session start time"); err != nil {
		return err
	}
	if err := validateRepositoryEnd(record.State, record.EndedAt); err != nil {
		return err
	}
	return validateRepositoryJSON(record.ParametersJSON, maxRepositoryJSONBytes, "session parameters")
}

func validateTaskRecord(record TaskRecord) error {
	if err := validateRepositoryID(string(record.ID), "task ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.AnalyzerID), "analyzer ID"); err != nil {
		return err
	}
	if err := validateRepositoryText(record.Operation, "task operation", false); err != nil {
		return err
	}
	if !core.IsKnownStatus(record.State) {
		return repositoryInvalid("create task record", "task state is unknown")
	}
	if record.Attempt <= 0 {
		return repositoryInvalid("create task record", "task attempt must be positive")
	}
	if err := validateRepositoryTime(record.StartedAt, "task start time"); err != nil {
		return err
	}
	if err := validateRepositoryEnd(record.State, record.EndedAt); err != nil {
		return err
	}
	return validateTaskErrorFields(record.ErrorKind, record.ErrorMessage, record.CancellationReason)
}

func validateAnalyzerSnapshot(record AnalyzerSnapshot) error {
	if err := validateRepositoryID(string(record.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.AnalyzerID), "analyzer ID"); err != nil {
		return err
	}
	if err := validateRepositoryText(record.Version, "analyzer version", false); err != nil {
		return err
	}
	if err := validateRepositoryJSON(record.CapabilitiesJSON, maxAnalyzerJSONBytes, "analyzer capabilities"); err != nil {
		return err
	}
	return validateRepositoryJSON(record.ConfigurationSchemaJSON, maxAnalyzerJSONBytes, "analyzer configuration schema")
}

func validateConfigurationInput(record ConfigurationSnapshotInput) error {
	if err := validateRepositoryID(string(record.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryTime(record.CapturedAt, "configuration capture time"); err != nil {
		return err
	}
	return validateRepositoryJSON(record.EffectiveConfigJSON, maxRepositoryJSONBytes, "effective configuration")
}

func validateConfigurationSnapshot(record ConfigurationSnapshot) error {
	if err := validateRepositoryID(string(record.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryJSON(record.EffectiveConfigJSON, maxRepositoryJSONBytes, "effective configuration"); err != nil {
		return err
	}
	if len(record.ConfigSHA256) != sha256.Size*2 || strings.ToLower(record.ConfigSHA256) != record.ConfigSHA256 {
		return repositoryInvalid("read configuration snapshot", "configuration checksum is invalid")
	}
	if err := validateRepositoryTime(record.CapturedAt, "configuration capture time"); err != nil {
		return err
	}
	hash := sha256.Sum256(record.EffectiveConfigJSON)
	if record.ConfigSHA256 != hex.EncodeToString(hash[:]) {
		return repositoryInvalid("read configuration snapshot", "configuration checksum does not match bytes")
	}
	return nil
}

func validateSessionStateUpdate(update SessionStateUpdate) error {
	if err := validateRepositoryID(string(update.ID), "session ID"); err != nil {
		return err
	}
	if !core.IsKnownStatus(update.State) {
		return repositoryInvalid("update session state", "session state is unknown")
	}
	return validateRepositoryEnd(update.State, update.EndedAt)
}

func validateTaskStateUpdate(update TaskStateUpdate) error {
	if err := validateRepositoryID(string(update.ID), "task ID"); err != nil {
		return err
	}
	if !core.IsKnownStatus(update.State) {
		return repositoryInvalid("update task state", "task state is unknown")
	}
	if err := validateRepositoryEnd(update.State, update.EndedAt); err != nil {
		return err
	}
	return validateTaskErrorFields(update.ErrorKind, update.ErrorMessage, update.CancellationReason)
}

func validateTaskErrorFields(kind core.Kind, message, cancellation string) error {
	if kind != "" && !core.IsKnownKind(kind) {
		return repositoryInvalid("validate task error", "task error kind is unknown")
	}
	if message != "" {
		if kind == "" {
			return repositoryInvalid("validate task error", "task error message requires an error kind")
		}
		if err := validateRepositoryText(message, "task error message", false); err != nil {
			return err
		}
	}
	if cancellation != "" {
		if err := validateRepositoryText(cancellation, "task cancellation reason", false); err != nil {
			return err
		}
	}
	return nil
}

func validateRepositoryEnd(state core.Status, endedAt *time.Time) error {
	terminal := state == core.StatusCompleted || state == core.StatusPartial || state == core.StatusFailed || state == core.StatusCancelled
	if terminal && endedAt == nil {
		return repositoryInvalid("validate lifecycle record", "terminal state requires an end time")
	}
	if !terminal && endedAt != nil {
		return repositoryInvalid("validate lifecycle record", "nonterminal state cannot have an end time")
	}
	if endedAt != nil {
		return validateRepositoryTime(*endedAt, "lifecycle end time")
	}
	return nil
}

func validateRepositoryID(value, label string) error {
	if value == "" || len(value) > maxRepositoryIDBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return repositoryInvalid("validate repository record", fmt.Sprintf("%s is empty, invalid, or too large", label))
	}
	return nil
}

func validateRepositoryText(value, label string, optional bool) error {
	if optional && value == "" {
		return nil
	}
	if value == "" || len(value) > maxRepositoryTextBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return repositoryInvalid("validate repository record", fmt.Sprintf("%s is empty, invalid, or too large", label))
	}
	return nil
}

func validateRepositoryJSON(value []byte, limit int, label string) error {
	if len(value) == 0 || len(value) > limit || !utf8.Valid(value) || !json.Valid(value) {
		return repositoryInvalid("validate repository record", fmt.Sprintf("%s is invalid or too large", label))
	}
	return nil
}

func validateRepositoryTime(value time.Time, label string) error {
	if value.IsZero() {
		return repositoryInvalid("validate repository record", label+" is required")
	}
	return nil
}

func validateRepositoryLimit(limit int) error {
	if limit <= 0 || limit > maxRepositoryPageSize {
		return repositoryInvalid("read repository records", "record limit is outside the supported range")
	}
	return nil
}

func formatRepositoryTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func parseRepositoryTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() {
		if err == nil {
			err = errors.New("timestamp is zero")
		}
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func nullableRepositoryTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return formatRepositoryTime(*value)
}

func nullableRepositoryString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

type repositoryScanner interface {
	Scan(dest ...any) error
}

func scanSession(scanner repositoryScanner) (SessionRecord, error) {
	var record SessionRecord
	var id, analyzerID, mode, state, startedAt, endedAt string
	var nullableEndedAt sql.NullString
	var parameters string
	if err := scanner.Scan(&id, &analyzerID, &record.Command, &record.TargetDescription, &mode, &state, &startedAt, &nullableEndedAt, &record.OutputDirectory, &record.AppVersion, &record.HostPlatform, &parameters); err != nil {
		return SessionRecord{}, err
	}
	record.ID = core.SessionID(id)
	record.AnalyzerID = core.AnalyzerID(analyzerID)
	record.Mode = core.Mode(mode)
	record.State = core.Status(state)
	parsed, err := parseRepositoryTime(startedAt)
	if err != nil {
		return SessionRecord{}, err
	}
	record.StartedAt = parsed
	if nullableEndedAt.Valid {
		endedAt = nullableEndedAt.String
		parsed, err := parseRepositoryTime(endedAt)
		if err != nil {
			return SessionRecord{}, err
		}
		record.EndedAt = &parsed
	}
	record.ParametersJSON = []byte(parameters)
	if err := validateSessionRecord(record); err != nil {
		return SessionRecord{}, err
	}
	return cloneSessionRecord(record), nil
}

func scanTask(scanner repositoryScanner) (TaskRecord, error) {
	var record TaskRecord
	var id, sessionID, analyzerID, state, startedAt string
	var endedAt, errorKind, errorMessage, cancellationReason sql.NullString
	if err := scanner.Scan(&id, &sessionID, &analyzerID, &record.Operation, &state, &record.Attempt, &startedAt, &endedAt, &errorKind, &errorMessage, &cancellationReason); err != nil {
		return TaskRecord{}, err
	}
	record.ID = core.TaskID(id)
	record.SessionID = core.SessionID(sessionID)
	record.AnalyzerID = core.AnalyzerID(analyzerID)
	record.State = core.Status(state)
	if endedAt.Valid {
		parsed, err := parseRepositoryTime(endedAt.String)
		if err != nil {
			return TaskRecord{}, err
		}
		record.EndedAt = &parsed
	}
	if errorKind.Valid {
		record.ErrorKind = core.Kind(errorKind.String)
	}
	if errorMessage.Valid {
		record.ErrorMessage = errorMessage.String
	}
	if cancellationReason.Valid {
		record.CancellationReason = cancellationReason.String
	}
	parsed, err := parseRepositoryTime(startedAt)
	if err != nil {
		return TaskRecord{}, err
	}
	record.StartedAt = parsed
	if err := validateTaskRecord(record); err != nil {
		return TaskRecord{}, err
	}
	return cloneTaskRecord(record), nil
}

func cloneSessionRecord(record SessionRecord) SessionRecord {
	record.ParametersJSON = append([]byte(nil), record.ParametersJSON...)
	if record.EndedAt != nil {
		endedAt := record.EndedAt.UTC()
		record.EndedAt = &endedAt
	}
	return record
}

func cloneTaskRecord(record TaskRecord) TaskRecord {
	if record.EndedAt != nil {
		endedAt := record.EndedAt.UTC()
		record.EndedAt = &endedAt
	}
	return record
}

func cloneAnalyzerSnapshot(record AnalyzerSnapshot) AnalyzerSnapshot {
	record.CapabilitiesJSON = append([]byte(nil), record.CapabilitiesJSON...)
	record.ConfigurationSchemaJSON = append([]byte(nil), record.ConfigurationSchemaJSON...)
	return record
}

func cloneConfigurationSnapshot(record ConfigurationSnapshot) ConfigurationSnapshot {
	record.EffectiveConfigJSON = append([]byte(nil), record.EffectiveConfigJSON...)
	return record
}

func repositoryInvalid(operation, message string) error {
	return core.NewError(core.InvalidInput, operation, message, nil, false)
}

func repositoryDatabase(operation string, cause error) error {
	return core.NewError(core.Database, operation, "local database operation failed", cause, false)
}

func repositoryNotFound(operation string) error {
	return core.NewError(core.Database, operation, "requested record was not found", sql.ErrNoRows, false)
}

func repositoryScanError(operation string, cause error) error {
	if errors.Is(cause, sql.ErrNoRows) {
		return repositoryNotFound(operation)
	}
	if structured, ok := core.AsError(cause); ok && core.IsKnownKind(structured.Kind) {
		return cause
	}
	return repositoryDatabase(operation, cause)
}
