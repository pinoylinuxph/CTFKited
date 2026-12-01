package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	eventcontract "github.com/pinoylinuxph/ctfkited/internal/event"
)

const (
	maxEvidenceReferences  = 64
	maxCandidateProvenance = 64
	maxCandidateValueBytes = 4096
	maxCandidateIDBytes    = 256
	maxEventSequenceSQLite = 1<<63 - 1
)

// EventRepository persists reliable, sanitized event envelopes in SQLite.
// Coalescible events remain owned by the filesystem event stream.
type EventRepository struct {
	db *sql.DB
}

// FindingRepository persists standardized findings and their bounded evidence
// references. Artifact and tool-execution metadata are owned by later units.
type FindingRepository struct {
	db *sql.DB
}

// FlagCandidateRepository persists session-scoped candidate observations and
// their provenance links.
type FlagCandidateRepository struct {
	db *sql.DB
}

// FindingRecord carries the task relationship omitted from core.Finding.
type FindingRecord struct {
	Finding core.Finding
	TaskID  core.TaskID
}

// ProvenanceRecord identifies one bounded source reference for a candidate.
type ProvenanceRecord struct {
	Kind      core.EvidenceKind `json:"kind"`
	Reference string            `json:"reference"`
	Method    string            `json:"method"`
	Location  string            `json:"location"`
}

// FlagCandidateObservation describes one analyzer observation. ID is retained
// for a new normalized candidate and must match an existing candidate on merge.
type FlagCandidateObservation struct {
	ID                 string
	SessionID          core.SessionID
	NormalizedValue    string
	OriginalValue      string
	SeenAt             time.Time
	Confidence         core.Confidence
	VerificationStatus core.VerificationStatus
	Provenance         []ProvenanceRecord
}

// FlagCandidateRecord is the bounded durable candidate representation.
type FlagCandidateRecord struct {
	ID                 string
	SessionID          core.SessionID
	NormalizedValue    string
	OriginalValue      string
	FirstSeen          time.Time
	LastSeen           time.Time
	Confidence         core.Confidence
	VerificationStatus core.VerificationStatus
	Provenance         []ProvenanceRecord
}

// NewEventRepository constructs an event repository over an opened and
// migrated SQLite handle.
func NewEventRepository(db *sql.DB) (*EventRepository, error) {
	if db == nil {
		return nil, repositoryInvalid("create event repository", "database handle is required")
	}
	return &EventRepository{db: db}, nil
}

// NewFindingRepository constructs a finding repository over an opened and
// migrated SQLite handle.
func NewFindingRepository(db *sql.DB) (*FindingRepository, error) {
	if db == nil {
		return nil, repositoryInvalid("create finding repository", "database handle is required")
	}
	return &FindingRepository{db: db}, nil
}

// NewFlagCandidateRepository constructs a candidate repository over an opened
// and migrated SQLite handle.
func NewFlagCandidateRepository(db *sql.DB) (*FlagCandidateRepository, error) {
	if db == nil {
		return nil, repositoryInvalid("create flag candidate repository", "database handle is required")
	}
	return &FlagCandidateRepository{db: db}, nil
}

// Append persists one reliable event. The event gateway remains the owner of
// sequence assignment; this repository validates and sanitizes again before
// durable storage.
func (repository *EventRepository) Append(ctx context.Context, envelope eventcontract.Envelope) error {
	if err := repository.validate("append event", ctx); err != nil {
		return err
	}
	sanitized, err := eventcontract.Sanitize(envelope)
	if err != nil {
		return err
	}
	if sanitized.Type.Reliability() != eventcontract.Reliable {
		return repositoryInvalid("append event", "coalescible events are not durable important events")
	}
	if sanitized.Sequence > uint64(maxEventSequenceSQLite) {
		return repositoryInvalid("append event", "event sequence exceeds sqlite bounds")
	}
	if err := repository.validateTaskIdentity(ctx, sanitized.SessionID, sanitized.TaskID, sanitized.AnalyzerID); err != nil {
		return err
	}
	payload, err := json.Marshal(sanitized)
	if err != nil {
		return repositoryInvalid("append event", "event envelope is not serializable")
	}
	if err := validateRepositoryJSON(payload, maxRepositoryJSONBytes, "event envelope"); err != nil {
		return err
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return contextOrDatabaseError("append event", err)
	}
	committed := false
	defer rollbackRepositoryTx(ctx, tx, &committed)
	var maximum sql.NullInt64
	if err := tx.QueryRowContext(ctx, "SELECT MAX(sequence) FROM events WHERE session_id = ?", string(sanitized.SessionID)).Scan(&maximum); err != nil {
		return contextOrDatabaseError("append event", err)
	}
	if maximum.Valid && sanitized.Sequence <= uint64(maximum.Int64) {
		return repositoryInvalid("append event", "event sequence is not greater than the latest session sequence")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO events
        (session_id, sequence, task_id, schema_version, event_type, occurred_at, payload_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)`, string(sanitized.SessionID), int64(sanitized.Sequence),
		string(sanitized.TaskID), int(sanitized.SchemaVersion), string(sanitized.Type),
		formatRepositoryTime(sanitized.Timestamp), string(payload))
	if err != nil {
		return contextOrDatabaseError("append event", err)
	}
	if err := tx.Commit(); err != nil {
		return contextOrDatabaseError("append event", err)
	}
	committed = true
	return nil
}

// List returns reliable events for one session in sequence order after the
// supplied cursor.
func (repository *EventRepository) List(ctx context.Context, sessionID core.SessionID, after uint64, limit int) ([]eventcontract.Envelope, error) {
	if err := repository.validate("list events", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if after > uint64(maxEventSequenceSQLite) {
		return nil, repositoryInvalid("list events", "event cursor exceeds sqlite bounds")
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, `SELECT sequence, payload_json FROM events
        WHERE session_id = ? AND sequence > ? ORDER BY sequence ASC LIMIT ?`,
		string(sessionID), int64(after), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list events", err)
	}
	defer rows.Close()
	result := make([]eventcontract.Envelope, 0)
	for rows.Next() {
		var sequence int64
		var payload string
		if err := rows.Scan(&sequence, &payload); err != nil {
			return nil, repositoryScanError("list events", err)
		}
		if err := validateRepositoryJSON([]byte(payload), maxRepositoryJSONBytes, "event envelope"); err != nil {
			return nil, repositoryScanError("list events", err)
		}
		var envelope eventcontract.Envelope
		if err := json.Unmarshal([]byte(payload), &envelope); err != nil {
			return nil, repositoryScanError("list events", err)
		}
		if err := envelope.Validate(); err != nil {
			return nil, repositoryScanError("list events", err)
		}
		if envelope.SessionID != sessionID || envelope.Sequence != uint64(sequence) || envelope.Type.Reliability() != eventcontract.Reliable {
			return nil, repositoryScanError("list events", errors.New("stored event identity is inconsistent"))
		}
		result = append(result, envelope.Clone())
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError("list events", err)
	}
	return result, nil
}

// Create persists one finding and its bounded evidence JSON atomically.
func (repository *FindingRepository) Create(ctx context.Context, record FindingRecord) error {
	if err := repository.validate("create finding", ctx); err != nil {
		return err
	}
	if err := validateFindingRecord(record); err != nil {
		return err
	}
	sanitized, err := sanitizeFindingRecord(record)
	if err != nil {
		return err
	}
	record = sanitized
	if err := repository.validateFindingRelationships(ctx, record); err != nil {
		return err
	}
	evidence, err := json.Marshal(record.Finding.Evidence)
	if err != nil {
		return repositoryInvalid("create finding", "finding evidence is not serializable")
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return contextOrDatabaseError("create finding", err)
	}
	committed := false
	defer rollbackRepositoryTx(ctx, tx, &committed)
	_, err = tx.ExecContext(ctx, `INSERT INTO findings
        (id, session_id, task_id, analyzer_id, type, summary, detail, severity,
         source_artifact_id, suggested_action, location, tool_execution_id,
         confidence, verification_status, timestamp, evidence_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(record.Finding.ID), string(record.Finding.SessionID), string(record.TaskID),
		string(record.Finding.AnalyzerID), record.Finding.Type, record.Finding.Summary,
		record.Finding.Detail, nullableRepositoryString(string(record.Finding.Severity)),
		nullableRepositoryString(string(record.Finding.SourceArtifactID)), record.Finding.SuggestedAction,
		record.Finding.Location, nullableRepositoryString(string(record.Finding.ToolExecutionID)),
		string(record.Finding.Confidence), string(record.Finding.VerificationStatus),
		formatRepositoryTime(record.Finding.Timestamp), string(evidence))
	if err != nil {
		return contextOrDatabaseError("create finding", err)
	}
	if err := tx.Commit(); err != nil {
		return contextOrDatabaseError("create finding", err)
	}
	committed = true
	return nil
}

func sanitizeFindingRecord(record FindingRecord) (FindingRecord, error) {
	record.Finding.TaskID = record.TaskID
	envelope := eventcontract.Envelope{
		SchemaVersion: eventcontract.SchemaVersion,
		Sequence:      1,
		Type:          eventcontract.TypeFinding,
		Timestamp:     record.Finding.Timestamp,
		SessionID:     record.Finding.SessionID,
		TaskID:        record.TaskID,
		AnalyzerID:    record.Finding.AnalyzerID,
		Message:       "finding",
		Payload: eventcontract.Payload{
			Finding: &record.Finding,
		},
	}
	sanitized, err := eventcontract.Sanitize(envelope)
	if err != nil {
		return FindingRecord{}, err
	}
	record.Finding = *sanitized.Payload.Finding
	if err := validateFindingRecord(record); err != nil {
		return FindingRecord{}, err
	}
	return record, nil
}

// Get returns one finding by ID.
func (repository *FindingRepository) Get(ctx context.Context, id core.FindingID) (FindingRecord, error) {
	if err := repository.validate("read finding", ctx); err != nil {
		return FindingRecord{}, err
	}
	if err := validateRepositoryID(string(id), "finding ID"); err != nil {
		return FindingRecord{}, err
	}
	row := repository.db.QueryRowContext(ctx, findingSelect+" WHERE id = ?", string(id))
	record, err := scanFinding(row)
	if err != nil {
		return FindingRecord{}, repositoryScanError("read finding", err)
	}
	return record, nil
}

// List returns findings for one session in deterministic timestamp/ID order.
func (repository *FindingRepository) List(ctx context.Context, sessionID core.SessionID, limit int) ([]FindingRecord, error) {
	if err := repository.validate("list findings", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, findingSelect+" WHERE session_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?", string(sessionID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list findings", err)
	}
	defer rows.Close()
	return scanFindingRows(rows, "list findings")
}

// ListForTask returns findings for one task in deterministic timestamp/ID
// order.
func (repository *FindingRepository) ListForTask(ctx context.Context, taskID core.TaskID, limit int) ([]FindingRecord, error) {
	if err := repository.validate("list task findings", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(taskID), "task ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, findingSelect+" WHERE task_id = ? ORDER BY timestamp ASC, id ASC LIMIT ?", string(taskID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list task findings", err)
	}
	defer rows.Close()
	return scanFindingRows(rows, "list task findings")
}

// UpsertObservation merges one candidate observation and its provenance in a
// serialized SQLite write transaction.
func (repository *FlagCandidateRepository) UpsertObservation(ctx context.Context, observation FlagCandidateObservation) (FlagCandidateRecord, error) {
	if err := repository.validate("upsert flag candidate", ctx); err != nil {
		return FlagCandidateRecord{}, err
	}
	if err := validateCandidateObservation(observation); err != nil {
		return FlagCandidateRecord{}, err
	}
	if observation.VerificationStatus == core.VerificationOperatorVerified {
		return FlagCandidateRecord{}, repositoryInvalid("upsert flag candidate", "operator verification requires explicit confirmation")
	}
	connection, err := repository.db.Conn(ctx)
	if err != nil {
		return FlagCandidateRecord{}, contextOrDatabaseError("upsert flag candidate", err)
	}
	defer connection.Close()
	if _, err := connection.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return FlagCandidateRecord{}, contextOrDatabaseError("upsert flag candidate", err)
	}
	committed := false
	defer rollbackRepositoryConn(ctx, connection, &committed)
	var record FlagCandidateRecord
	var storedSession, storedConfidence, storedVerification, storedProvenance string
	row := connection.QueryRowContext(ctx, `SELECT id, session_id, normalized_value,
        original_value, first_seen, last_seen, confidence, verification_status, provenance_json
        FROM flag_candidates WHERE session_id = ? AND normalized_value = ?`,
		string(observation.SessionID), observation.NormalizedValue)
	var firstSeen, lastSeen string
	err = row.Scan(&record.ID, &storedSession, &record.NormalizedValue, &record.OriginalValue,
		&firstSeen, &lastSeen, &storedConfidence, &storedVerification, &storedProvenance)
	record.SessionID = core.SessionID(storedSession)
	record.Confidence = core.Confidence(storedConfidence)
	record.VerificationStatus = core.VerificationStatus(storedVerification)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return FlagCandidateRecord{}, repositoryScanError("upsert flag candidate", err)
	}
	if exists {
		parsedFirst, parseErr := parseRepositoryTime(firstSeen)
		if parseErr != nil {
			return FlagCandidateRecord{}, repositoryScanError("upsert flag candidate", parseErr)
		}
		parsedLast, parseErr := parseRepositoryTime(lastSeen)
		if parseErr != nil {
			return FlagCandidateRecord{}, repositoryScanError("upsert flag candidate", parseErr)
		}
		record.FirstSeen, record.LastSeen = parsedFirst, parsedLast
		if record.ID != observation.ID {
			return FlagCandidateRecord{}, repositoryInvalid("upsert flag candidate", "candidate identity conflicts with normalized value")
		}
		if observation.SeenAt.Before(record.FirstSeen) {
			record.FirstSeen = observation.SeenAt
		}
		if observation.SeenAt.After(record.LastSeen) {
			record.LastSeen = observation.SeenAt
		}
		record.Confidence = mergeConfidence(record.Confidence, observation.Confidence)
		record.VerificationStatus = mergeVerification(record.VerificationStatus, observation.VerificationStatus)
		if err := validateRepositoryJSON([]byte(storedProvenance), maxRepositoryJSONBytes, "candidate provenance"); err != nil {
			return FlagCandidateRecord{}, repositoryScanError("upsert flag candidate", err)
		}
		if err := json.Unmarshal([]byte(storedProvenance), &record.Provenance); err != nil {
			return FlagCandidateRecord{}, repositoryScanError("upsert flag candidate", err)
		}
		record.Provenance = mergeProvenance(record.Provenance, observation.Provenance)
		if err := validateProvenance(record.Provenance); err != nil {
			return FlagCandidateRecord{}, err
		}
		provenanceJSON, marshalErr := json.Marshal(record.Provenance)
		if marshalErr != nil {
			return FlagCandidateRecord{}, repositoryInvalid("upsert flag candidate", "candidate provenance is not serializable")
		}
		if _, err := connection.ExecContext(ctx, `UPDATE flag_candidates SET first_seen = ?,
            last_seen = ?, confidence = ?, verification_status = ?, provenance_json = ?
            WHERE id = ?`, formatRepositoryTime(record.FirstSeen), formatRepositoryTime(record.LastSeen),
			string(record.Confidence), string(record.VerificationStatus), string(provenanceJSON), record.ID); err != nil {
			return FlagCandidateRecord{}, contextOrDatabaseError("upsert flag candidate", err)
		}
	} else {
		record = FlagCandidateRecord{
			ID:                 observation.ID,
			SessionID:          observation.SessionID,
			NormalizedValue:    observation.NormalizedValue,
			OriginalValue:      observation.OriginalValue,
			FirstSeen:          observation.SeenAt,
			LastSeen:           observation.SeenAt,
			Confidence:         observation.Confidence,
			VerificationStatus: observation.VerificationStatus,
			Provenance:         append([]ProvenanceRecord(nil), observation.Provenance...),
		}
		provenanceJSON, marshalErr := json.Marshal(record.Provenance)
		if marshalErr != nil {
			return FlagCandidateRecord{}, repositoryInvalid("upsert flag candidate", "candidate provenance is not serializable")
		}
		if _, err := connection.ExecContext(ctx, `INSERT INTO flag_candidates
            (id, session_id, normalized_value, original_value, first_seen, last_seen,
             confidence, verification_status, provenance_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, record.ID, string(record.SessionID), record.NormalizedValue,
			record.OriginalValue, formatRepositoryTime(record.FirstSeen), formatRepositoryTime(record.LastSeen),
			string(record.Confidence), string(record.VerificationStatus), string(provenanceJSON)); err != nil {
			return FlagCandidateRecord{}, contextOrDatabaseError("upsert flag candidate", err)
		}
	}
	for _, provenance := range observation.Provenance {
		if _, err := connection.ExecContext(ctx, `INSERT OR IGNORE INTO flag_candidate_evidence
            (candidate_id, evidence_kind, evidence_reference, method, location)
            VALUES (?, ?, ?, ?, ?)`, record.ID, string(provenance.Kind), provenance.Reference,
			provenance.Method, provenance.Location); err != nil {
			return FlagCandidateRecord{}, contextOrDatabaseError("persist candidate provenance", err)
		}
	}
	if _, err := connection.ExecContext(ctx, "COMMIT"); err != nil {
		return FlagCandidateRecord{}, contextOrDatabaseError("upsert flag candidate", err)
	}
	committed = true
	return cloneFlagCandidateRecord(record), nil
}

// Get returns one candidate by ID, including its stored provenance summary.
func (repository *FlagCandidateRepository) Get(ctx context.Context, sessionID core.SessionID, id string) (FlagCandidateRecord, error) {
	if err := repository.validate("read flag candidate", ctx); err != nil {
		return FlagCandidateRecord{}, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return FlagCandidateRecord{}, err
	}
	if err := validateCandidateID(id); err != nil {
		return FlagCandidateRecord{}, err
	}
	row := repository.db.QueryRowContext(ctx, `SELECT id, session_id, normalized_value,
        original_value, first_seen, last_seen, confidence, verification_status, provenance_json
        FROM flag_candidates WHERE session_id = ? AND id = ?`, string(sessionID), id)
	record, err := scanFlagCandidate(row)
	if err != nil {
		return FlagCandidateRecord{}, repositoryScanError("read flag candidate", err)
	}
	return record, nil
}

// List returns candidates for one session in deterministic most-recent-first
// order.
func (repository *FlagCandidateRepository) List(ctx context.Context, sessionID core.SessionID, limit int) ([]FlagCandidateRecord, error) {
	if err := repository.validate("list flag candidates", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, `SELECT id, session_id, normalized_value,
        original_value, first_seen, last_seen, confidence, verification_status, provenance_json
        FROM flag_candidates WHERE session_id = ? ORDER BY last_seen DESC, id DESC LIMIT ?`, string(sessionID), limit)
	if err != nil {
		return nil, contextOrDatabaseError("list flag candidates", err)
	}
	defer rows.Close()
	result := make([]FlagCandidateRecord, 0)
	for rows.Next() {
		record, err := scanFlagCandidate(rows)
		if err != nil {
			return nil, repositoryScanError("list flag candidates", err)
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError("list flag candidates", err)
	}
	return result, nil
}

// ListProvenance returns the durable evidence links for one session-scoped
// candidate in deterministic order.
func (repository *FlagCandidateRepository) ListProvenance(ctx context.Context, sessionID core.SessionID, id string, limit int) ([]ProvenanceRecord, error) {
	if err := repository.validate("list candidate provenance", ctx); err != nil {
		return nil, err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return nil, err
	}
	if err := validateCandidateID(id); err != nil {
		return nil, err
	}
	if err := validateRepositoryLimit(limit); err != nil {
		return nil, err
	}
	rows, err := repository.db.QueryContext(ctx, `SELECT e.evidence_kind, e.evidence_reference,
        e.method, e.location FROM flag_candidate_evidence e
        JOIN flag_candidates c ON c.id = e.candidate_id
        WHERE c.session_id = ? AND c.id = ?
        ORDER BY e.evidence_kind ASC, e.evidence_reference ASC, e.method ASC, e.location ASC LIMIT ?`,
		string(sessionID), id, limit)
	if err != nil {
		return nil, contextOrDatabaseError("list candidate provenance", err)
	}
	defer rows.Close()
	result := make([]ProvenanceRecord, 0)
	for rows.Next() {
		var record ProvenanceRecord
		var kind string
		if err := rows.Scan(&kind, &record.Reference, &record.Method, &record.Location); err != nil {
			return nil, repositoryScanError("list candidate provenance", err)
		}
		record.Kind = core.EvidenceKind(kind)
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, contextOrDatabaseError("list candidate provenance", err)
	}
	return append([]ProvenanceRecord(nil), result...), nil
}

// MarkOperatorVerified is the only repository method that can assign the
// operator-verified status to a candidate.
func (repository *FlagCandidateRepository) MarkOperatorVerified(ctx context.Context, sessionID core.SessionID, id string) error {
	if err := repository.validate("verify flag candidate", ctx); err != nil {
		return err
	}
	if err := validateRepositoryID(string(sessionID), "session ID"); err != nil {
		return err
	}
	if err := validateCandidateID(id); err != nil {
		return err
	}
	result, err := repository.db.ExecContext(ctx, `UPDATE flag_candidates SET verification_status = ?
        WHERE session_id = ? AND id = ?`, string(core.VerificationOperatorVerified), string(sessionID), id)
	if err != nil {
		return contextOrDatabaseError("verify flag candidate", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return repositoryDatabase("verify flag candidate", err)
	}
	if affected != 1 {
		return repositoryNotFound("verify flag candidate")
	}
	return nil
}

func (repository *EventRepository) validate(operation string, ctx context.Context) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid(operation, "event repository is unavailable")
	}
	return validateRepositoryContext(operation, ctx)
}

func (repository *FindingRepository) validate(operation string, ctx context.Context) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid(operation, "finding repository is unavailable")
	}
	return validateRepositoryContext(operation, ctx)
}

func (repository *FlagCandidateRepository) validate(operation string, ctx context.Context) error {
	if repository == nil || repository.db == nil {
		return repositoryInvalid(operation, "flag candidate repository is unavailable")
	}
	return validateRepositoryContext(operation, ctx)
}

func validateRepositoryContext(operation string, ctx context.Context) error {
	if ctx == nil {
		return repositoryInvalid(operation, "context is required")
	}
	if err := ctx.Err(); err != nil {
		return contextOrDatabaseError(operation, err)
	}
	return nil
}

func (repository *EventRepository) validateTaskIdentity(ctx context.Context, sessionID core.SessionID, taskID core.TaskID, analyzerID core.AnalyzerID) error {
	var storedSession, storedAnalyzer string
	err := repository.db.QueryRowContext(ctx, "SELECT session_id, analyzer_id FROM tasks WHERE id = ?", string(taskID)).Scan(&storedSession, &storedAnalyzer)
	if err != nil {
		return repositoryScanError("validate event task", err)
	}
	if storedSession != string(sessionID) || storedAnalyzer != string(analyzerID) {
		return repositoryInvalid("append event", "event task and analyzer relationship is invalid")
	}
	return nil
}

func (repository *FindingRepository) validateFindingRelationships(ctx context.Context, record FindingRecord) error {
	var sessionID, analyzerID string
	if err := repository.db.QueryRowContext(ctx, "SELECT session_id, analyzer_id FROM tasks WHERE id = ?", string(record.TaskID)).Scan(&sessionID, &analyzerID); err != nil {
		return repositoryScanError("validate finding task", err)
	}
	if sessionID != string(record.Finding.SessionID) || analyzerID != string(record.Finding.AnalyzerID) {
		return repositoryInvalid("create finding", "finding task and analyzer relationship is invalid")
	}
	if !record.Finding.SourceArtifactID.IsZero() {
		if err := validateSessionReference(ctx, repository.db, "artifacts", record.Finding.SourceArtifactID, record.Finding.SessionID, "create finding"); err != nil {
			return err
		}
	}
	if !record.Finding.ToolExecutionID.IsZero() {
		if err := validateSessionReference(ctx, repository.db, "tool_executions", record.Finding.ToolExecutionID, record.Finding.SessionID, "create finding"); err != nil {
			return err
		}
	}
	return nil
}

func validateSessionReference[T ~string](ctx context.Context, db *sql.DB, table string, id T, sessionID core.SessionID, operation string) error {
	var storedSession string
	query := fmt.Sprintf("SELECT session_id FROM %s WHERE id = ?", table)
	if err := db.QueryRowContext(ctx, query, string(id)).Scan(&storedSession); err != nil {
		return repositoryScanError(operation, err)
	}
	if storedSession != string(sessionID) {
		return repositoryInvalid(operation, "referenced record belongs to another session")
	}
	return nil
}

func validateFindingRecord(record FindingRecord) error {
	finding := record.Finding
	if err := validateRepositoryID(string(finding.ID), "finding ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(finding.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.TaskID), "task ID"); err != nil {
		return err
	}
	if !record.Finding.TaskID.IsZero() && record.Finding.TaskID != record.TaskID {
		return repositoryInvalid("finding", "finding task ID does not match record task ID")
	}
	if err := validateRepositoryID(string(finding.AnalyzerID), "analyzer ID"); err != nil {
		return err
	}
	for _, value := range []struct {
		label    string
		value    string
		optional bool
	}{
		{"finding type", finding.Type, false},
		{"finding summary", finding.Summary, false},
		{"finding detail", finding.Detail, true},
		{"finding severity", string(finding.Severity), true},
		{"finding suggested action", finding.SuggestedAction, true},
		{"finding location", finding.Location, true},
	} {
		if err := validateRepositoryText(value.value, value.label, value.optional); err != nil {
			return err
		}
	}
	if !core.IsKnownConfidence(finding.Confidence) || !core.IsKnownVerificationStatus(finding.VerificationStatus) {
		return repositoryInvalid("create finding", "finding confidence or verification status is unknown")
	}
	if err := validateRepositoryTime(finding.Timestamp, "finding timestamp"); err != nil {
		return err
	}
	if len(finding.Evidence) == 0 || len(finding.Evidence) > maxEvidenceReferences {
		return repositoryInvalid("create finding", "finding evidence count is outside the supported bounds")
	}
	for _, evidence := range finding.Evidence {
		if !core.IsKnownEvidenceKind(evidence.Kind) {
			return repositoryInvalid("create finding", "finding evidence kind is unknown")
		}
		for _, value := range []struct {
			label string
			value string
		}{
			{"evidence reference", evidence.Reference},
			{"evidence method", evidence.Method},
			{"evidence location", evidence.Location},
		} {
			if err := validateRepositoryText(value.value, value.label, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCandidateObservation(observation FlagCandidateObservation) error {
	if err := validateCandidateID(observation.ID); err != nil {
		return err
	}
	if err := validateRepositoryID(string(observation.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateCandidateValue(observation.NormalizedValue, "normalized candidate value"); err != nil {
		return err
	}
	if err := validateCandidateValue(observation.OriginalValue, "original candidate value"); err != nil {
		return err
	}
	if err := validateRepositoryTime(observation.SeenAt, "candidate observation time"); err != nil {
		return err
	}
	if !core.IsKnownConfidence(observation.Confidence) || !core.IsKnownVerificationStatus(observation.VerificationStatus) {
		return repositoryInvalid("upsert flag candidate", "candidate confidence or verification status is unknown")
	}
	return validateProvenance(observation.Provenance)
}

func validateCandidateID(value string) error {
	if value == "" || len(value) > maxCandidateIDBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return repositoryInvalid("validate flag candidate", "candidate ID is empty, invalid, or too large")
	}
	return nil
}

func validateCandidateValue(value, label string) error {
	if value == "" || len(value) > maxCandidateValueBytes || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return repositoryInvalid("validate flag candidate", label+" is empty, invalid, or too large")
	}
	return nil
}

func validateProvenance(provenance []ProvenanceRecord) error {
	if len(provenance) > maxCandidateProvenance {
		return repositoryInvalid("validate provenance", "candidate provenance count exceeds the supported bound")
	}
	seen := make(map[string]struct{}, len(provenance))
	for _, record := range provenance {
		if !core.IsKnownEvidenceKind(record.Kind) {
			return repositoryInvalid("validate provenance", "provenance evidence kind is unknown")
		}
		for _, value := range []struct {
			label string
			value string
		}{
			{"provenance reference", record.Reference},
			{"provenance method", record.Method},
			{"provenance location", record.Location},
		} {
			if err := validateRepositoryText(value.value, value.label, false); err != nil {
				return err
			}
		}
		key := strings.Join([]string{string(record.Kind), record.Reference, record.Method, record.Location}, "\x00")
		if _, exists := seen[key]; exists {
			return repositoryInvalid("validate provenance", "duplicate provenance link")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func mergeConfidence(left, right core.Confidence) core.Confidence {
	if confidenceRank(right) > confidenceRank(left) {
		return right
	}
	return left
}

func confidenceRank(value core.Confidence) int {
	switch value {
	case core.ConfidenceHigh:
		return 3
	case core.ConfidenceMedium:
		return 2
	default:
		return 1
	}
}

func mergeVerification(left, right core.VerificationStatus) core.VerificationStatus {
	if verificationRank(right) > verificationRank(left) {
		return right
	}
	return left
}

func verificationRank(value core.VerificationStatus) int {
	switch value {
	case core.VerificationOperatorVerified:
		return 4
	case core.VerificationVerifiedLocal:
		return 3
	case core.VerificationHeuristic:
		return 2
	case core.VerificationObserved:
		return 1
	default:
		return 0
	}
}

func mergeProvenance(existing, incoming []ProvenanceRecord) []ProvenanceRecord {
	result := append([]ProvenanceRecord(nil), existing...)
	seen := make(map[string]struct{}, len(result)+len(incoming))
	for _, record := range result {
		seen[strings.Join([]string{string(record.Kind), record.Reference, record.Method, record.Location}, "\x00")] = struct{}{}
	}
	for _, record := range incoming {
		key := strings.Join([]string{string(record.Kind), record.Reference, record.Method, record.Location}, "\x00")
		if _, exists := seen[key]; !exists {
			result = append(result, record)
			seen[key] = struct{}{}
		}
	}
	return result
}

const findingSelect = `SELECT id, session_id, task_id, analyzer_id, type, summary,
    detail, severity, source_artifact_id, suggested_action, location,
    tool_execution_id, confidence, verification_status, timestamp, evidence_json
    FROM findings`

func scanFinding(scanner repositoryScanner) (FindingRecord, error) {
	var record FindingRecord
	var id, sessionID, taskID, analyzerID, severity, sourceArtifactID, toolExecutionID sql.NullString
	var confidence, verification, timestamp, evidenceJSON string
	if err := scanner.Scan(&id, &sessionID, &taskID, &analyzerID, &record.Finding.Type,
		&record.Finding.Summary, &record.Finding.Detail, &severity, &sourceArtifactID,
		&record.Finding.SuggestedAction, &record.Finding.Location, &toolExecutionID,
		&confidence, &verification, &timestamp, &evidenceJSON); err != nil {
		return FindingRecord{}, err
	}
	if err := validateRepositoryJSON([]byte(evidenceJSON), maxRepositoryJSONBytes, "finding evidence"); err != nil {
		return FindingRecord{}, err
	}
	record.Finding.ID = core.FindingID(id.String)
	record.Finding.SessionID = core.SessionID(sessionID.String)
	record.TaskID = core.TaskID(taskID.String)
	record.Finding.TaskID = record.TaskID
	record.Finding.AnalyzerID = core.AnalyzerID(analyzerID.String)
	if severity.Valid {
		record.Finding.Severity = core.Severity(severity.String)
	}
	if sourceArtifactID.Valid {
		record.Finding.SourceArtifactID = core.ArtifactID(sourceArtifactID.String)
	}
	if toolExecutionID.Valid {
		record.Finding.ToolExecutionID = core.ToolExecutionID(toolExecutionID.String)
	}
	record.Finding.Confidence = core.Confidence(confidence)
	record.Finding.VerificationStatus = core.VerificationStatus(verification)
	parsed, err := parseRepositoryTime(timestamp)
	if err != nil {
		return FindingRecord{}, err
	}
	record.Finding.Timestamp = parsed
	if err := json.Unmarshal([]byte(evidenceJSON), &record.Finding.Evidence); err != nil {
		return FindingRecord{}, err
	}
	if err := validateFindingRecord(record); err != nil {
		return FindingRecord{}, err
	}
	return cloneFindingRecord(record), nil
}

func scanFindingRows(rows *sql.Rows, operation string) ([]FindingRecord, error) {
	result := make([]FindingRecord, 0)
	for rows.Next() {
		record, err := scanFinding(rows)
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

func scanFlagCandidate(scanner repositoryScanner) (FlagCandidateRecord, error) {
	var record FlagCandidateRecord
	var sessionID string
	var firstSeen, lastSeen, confidence, verification, provenanceJSON string
	if err := scanner.Scan(&record.ID, &sessionID, &record.NormalizedValue, &record.OriginalValue,
		&firstSeen, &lastSeen, &confidence, &verification, &provenanceJSON); err != nil {
		return FlagCandidateRecord{}, err
	}
	record.SessionID = core.SessionID(sessionID)
	parsed, err := parseRepositoryTime(firstSeen)
	if err != nil {
		return FlagCandidateRecord{}, err
	}
	record.FirstSeen = parsed
	parsed, err = parseRepositoryTime(lastSeen)
	if err != nil {
		return FlagCandidateRecord{}, err
	}
	record.LastSeen = parsed
	record.Confidence = core.Confidence(confidence)
	record.VerificationStatus = core.VerificationStatus(verification)
	if err := validateRepositoryJSON([]byte(provenanceJSON), maxRepositoryJSONBytes, "candidate provenance"); err != nil {
		return FlagCandidateRecord{}, err
	}
	if err := json.Unmarshal([]byte(provenanceJSON), &record.Provenance); err != nil {
		return FlagCandidateRecord{}, err
	}
	if err := validateCandidateRecord(record); err != nil {
		return FlagCandidateRecord{}, err
	}
	return cloneFlagCandidateRecord(record), nil
}

func validateCandidateRecord(record FlagCandidateRecord) error {
	if err := validateCandidateID(record.ID); err != nil {
		return err
	}
	if err := validateRepositoryID(string(record.SessionID), "session ID"); err != nil {
		return err
	}
	if err := validateCandidateValue(record.NormalizedValue, "normalized candidate value"); err != nil {
		return err
	}
	if err := validateCandidateValue(record.OriginalValue, "original candidate value"); err != nil {
		return err
	}
	if err := validateRepositoryTime(record.FirstSeen, "candidate first-seen time"); err != nil {
		return err
	}
	if err := validateRepositoryTime(record.LastSeen, "candidate last-seen time"); err != nil {
		return err
	}
	if record.LastSeen.Before(record.FirstSeen) {
		return repositoryInvalid("read flag candidate", "candidate timestamps are out of order")
	}
	if !core.IsKnownConfidence(record.Confidence) || !core.IsKnownVerificationStatus(record.VerificationStatus) {
		return repositoryInvalid("read flag candidate", "candidate confidence or verification status is unknown")
	}
	return validateProvenance(record.Provenance)
}

func cloneFindingRecord(record FindingRecord) FindingRecord {
	record.Finding.Evidence = append([]core.EvidenceRef(nil), record.Finding.Evidence...)
	return record
}

func cloneFlagCandidateRecord(record FlagCandidateRecord) FlagCandidateRecord {
	record.Provenance = append([]ProvenanceRecord(nil), record.Provenance...)
	return record
}

func rollbackRepositoryTx(ctx context.Context, tx *sql.Tx, committed *bool) {
	if *committed {
		return
	}
	_ = ctx
	_ = tx.Rollback()
}

func rollbackRepositoryConn(ctx context.Context, connection *sql.Conn, committed *bool) {
	if *committed {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), migrationCleanupTimeout)
	defer cancel()
	_, _ = connection.ExecContext(cleanupCtx, "ROLLBACK")
}
