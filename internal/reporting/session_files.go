// Package reporting owns the private, contained filesystem representation of
// one analysis session and its bounded derived reports.
package reporting

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
	"github.com/pinoylinuxph/ctfkited/internal/storage"
)

const (
	ReportSchemaVersion = 1
	maxSessionIDBytes   = 128
	maxEventLineBytes   = 64 * 1024
	maxEventFileBytes   = 16 * 1024 * 1024
	maxReportBytes      = 2 * 1024 * 1024
	maxTextReportBytes  = 512 * 1024
	maxJSONValueBytes   = 64 * 1024
	maxJSONDepth        = 16
	maxJSONNodes        = 512
)

var (
	errClosed      = errors.New("reporting: session files are closed")
	errInvalidPath = errors.New("reporting: invalid contained path")
	errUnsupported = errors.New("reporting: unsupported report schema")
)

// Manifest is the stable, bounded metadata document for a session.
type Manifest struct {
	SchemaVersion       int             `json:"schema_version"`
	ApplicationVersion  string          `json:"application_version"`
	AnalyzerVersion     string          `json:"analyzer_version"`
	SessionID           core.SessionID  `json:"session_id"`
	TaskID              core.TaskID     `json:"task_id"`
	InputDescription    string          `json:"input_description"`
	InputSHA256         string          `json:"input_sha256,omitempty"`
	Platform            string          `json:"platform"`
	Mode                core.Mode       `json:"mode"`
	Parameters          json.RawMessage `json:"parameters,omitempty"`
	Limits              json.RawMessage `json:"limits,omitempty"`
	ScopeHash           string          `json:"scope_hash,omitempty"`
	ConfigurationHash   string          `json:"configuration_hash,omitempty"`
	ToolVersions        []string        `json:"tool_versions,omitempty"`
	StartedAt           time.Time       `json:"started_at"`
	EndedAt             *time.Time      `json:"ended_at,omitempty"`
	CompletionState     core.Status     `json:"completion_state"`
	ReportSchemaVersion int             `json:"report_schema_version"`
}

// Summary is a bounded derived view. IDs and counters refer to accepted
// repository records; it does not embed artifact or log bytes.
type Summary struct {
	SchemaVersion int            `json:"schema_version"`
	SessionID     core.SessionID `json:"session_id"`
	TaskID        core.TaskID    `json:"task_id"`
	Status        core.Status    `json:"status"`
	FindingCount  int            `json:"finding_count"`
	FlagCount     int            `json:"flag_count"`
	ArtifactCount int            `json:"artifact_count"`
	WarningCount  int            `json:"warning_count"`
	ErrorCount    int            `json:"error_count"`
	FindingIDs    []string       `json:"finding_ids,omitempty"`
	FlagIDs       []string       `json:"flag_ids,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
	StartedAt     time.Time      `json:"started_at"`
	EndedAt       *time.Time     `json:"ended_at,omitempty"`
}

// FindingReport is the safe report representation of a stored finding.
type FindingReport struct {
	ID                 core.FindingID          `json:"id"`
	SessionID          core.SessionID          `json:"session_id"`
	TaskID             core.TaskID             `json:"task_id"`
	AnalyzerID         core.AnalyzerID         `json:"analyzer_id"`
	Type               string                  `json:"type"`
	Summary            string                  `json:"summary"`
	Detail             string                  `json:"detail,omitempty"`
	Severity           core.Severity           `json:"severity,omitempty"`
	SourceArtifactID   core.ArtifactID         `json:"source_artifact_id,omitempty"`
	SuggestedAction    string                  `json:"suggested_action,omitempty"`
	Location           string                  `json:"location,omitempty"`
	ToolExecutionID    core.ToolExecutionID    `json:"tool_execution_id,omitempty"`
	Confidence         core.Confidence         `json:"confidence"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
	Timestamp          time.Time               `json:"timestamp"`
	Evidence           []core.EvidenceRef      `json:"evidence"`
}

// FlagReport is the safe report representation of a stored flag candidate.
type FlagReport struct {
	ID                 string                     `json:"id"`
	SessionID          core.SessionID             `json:"session_id"`
	NormalizedValue    string                     `json:"normalized_value"`
	FirstSeen          time.Time                  `json:"first_seen"`
	LastSeen           time.Time                  `json:"last_seen"`
	Confidence         core.Confidence            `json:"confidence"`
	VerificationStatus core.VerificationStatus    `json:"verification_status"`
	Provenance         []storage.ProvenanceRecord `json:"provenance"`
}

// ArtifactReference identifies a contained file whose bytes must match the
// accepted artifact metadata before it can be included in a report.
type ArtifactReference struct {
	ID           core.ArtifactID `json:"id"`
	RelativePath string          `json:"relative_path"`
	SHA256       string          `json:"sha256"`
	SizeBytes    int64           `json:"size_bytes"`
}

// ReportInput contains only typed, already-accepted records. It is the input
// to report reconstruction and never accepts arbitrary SQL rows or objects.
type ReportInput struct {
	Manifest  Manifest
	Summary   Summary
	Findings  []FindingReport
	Flags     []FlagReport
	Artifacts []ArtifactReference
}

// FindingSource, FlagSource, and ArtifactSource are the accepted repository
// read contracts used by reconstruction. The concrete storage repositories
// satisfy these interfaces without exposing SQL rows to this package.
type FindingSource interface {
	ListForTask(context.Context, core.TaskID, int) ([]storage.FindingRecord, error)
}

type FlagSource interface {
	List(context.Context, core.SessionID, int) ([]storage.FlagCandidateRecord, error)
}

type ArtifactSource interface {
	ListForTask(context.Context, core.TaskID, int) ([]storage.ArtifactRecord, error)
}

// RepositorySource is the accepted-record source for report reconstruction.
// Production callers pass the P03-U004/P03-U005 repository instances.
type RepositorySource struct {
	Findings  FindingSource
	Flags     FlagSource
	Artifacts ArtifactSource
	Limit     int
}

// SessionFiles owns one private session directory and its append-only event
// stream. It is not safe for concurrent use; callers serialize appends.
type SessionFiles struct {
	root         string
	sessionRoot  string
	sessionID    core.SessionID
	events       *os.File
	lastSequence uint64
	bytesWritten int64
	taskID       core.TaskID
	terminal     bool
	closed       bool
	writeFailed  bool
	renamePath   func(string, string) error
}

// NewSessionFiles creates a contained private session directory beneath an
// absolute private root. Existing non-empty event streams are rejected: V1
// does not silently resume arbitrary computation.
func NewSessionFiles(root string, sessionID core.SessionID, taskIDs ...core.TaskID) (*SessionFiles, error) {
	if err := validateAbsoluteRoot(root); err != nil {
		return nil, err
	}
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	if len(taskIDs) > 1 || (len(taskIDs) == 1 && taskIDs[0].IsZero()) {
		return nil, fmt.Errorf("invalid task ID")
	}
	if err := ensurePrivateDirectory(root, true); err != nil {
		return nil, err
	}
	sessionRoot := filepath.Join(root, string(sessionID))
	if err := ensureContainedDirectory(root, sessionRoot, true); err != nil {
		return nil, err
	}
	for _, name := range []string{"logs", "artifacts"} {
		if err := ensureContainedDirectory(root, filepath.Join(sessionRoot, name), true); err != nil {
			return nil, err
		}
	}
	eventsPath := filepath.Join(sessionRoot, "events.jsonl")
	if err := rejectExistingOutput(eventsPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open event stream: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("stat event stream: %w", err)
	}
	if info.Size() != 0 {
		_ = file.Close()
		return nil, fmt.Errorf("open event stream: existing content is not resumable")
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("restrict event stream: %w", err)
	}
	var taskID core.TaskID
	if len(taskIDs) == 1 {
		taskID = taskIDs[0]
	}
	return &SessionFiles{root: root, sessionRoot: sessionRoot, sessionID: sessionID, taskID: taskID, events: file, renamePath: os.Rename}, nil
}

// Root returns the private session directory path for integration layers.
func (files *SessionFiles) Root() string {
	if files == nil {
		return ""
	}
	return files.sessionRoot
}

// AppendEvent validates, sanitizes, bounds, and durably appends one event.
func (files *SessionFiles) AppendEvent(ctx context.Context, envelope event.Envelope) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if files == nil || files.events == nil || files.closed {
		return errClosed
	}
	if files.writeFailed {
		return errors.New("reporting: event stream is unusable after a write failure")
	}
	if files.terminal {
		return errors.New("reporting: terminal event has already been appended")
	}
	sanitized, err := event.Sanitize(envelope)
	if err != nil {
		return fmt.Errorf("validate event: %w", err)
	}
	if sanitized.SessionID != files.sessionID {
		return fmt.Errorf("validate event: session ID does not match session files")
	}
	if files.taskID.IsZero() {
		files.taskID = sanitized.TaskID
	} else if sanitized.TaskID != files.taskID {
		return fmt.Errorf("validate event: task ID does not match session files")
	}
	if sanitized.Sequence <= files.lastSequence {
		return fmt.Errorf("validate event: sequence must increase strictly")
	}
	line, err := json.Marshal(sanitized)
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	line = append(line, '\n')
	if len(line) > maxEventLineBytes {
		return fmt.Errorf("encode event: line exceeds %d bytes", maxEventLineBytes)
	}
	if files.bytesWritten+int64(len(line)) > maxEventFileBytes {
		return fmt.Errorf("encode event: event stream exceeds %d bytes", maxEventFileBytes)
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	n, err := files.events.Write(line)
	if err != nil || n != len(line) {
		files.writeFailed = true
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("append event: %w", err)
	}
	if err := files.events.Sync(); err != nil {
		files.writeFailed = true
		return fmt.Errorf("flush event stream: %w", err)
	}
	files.lastSequence = sanitized.Sequence
	files.bytesWritten += int64(len(line))
	if sanitized.Type == event.TypeCompleted || sanitized.Type == event.TypeFailed || sanitized.Type == event.TypeCancelled {
		files.terminal = true
	}
	return nil
}

// Close flushes and closes the event stream. It is idempotent after success.
func (files *SessionFiles) Close() error {
	if files == nil || files.events == nil || files.closed {
		return nil
	}
	if err := files.events.Sync(); err != nil {
		return fmt.Errorf("flush event stream: %w", err)
	}
	if err := files.events.Close(); err != nil {
		return fmt.Errorf("close event stream: %w", err)
	}
	files.closed = true
	return nil
}

// WriteManifest atomically replaces manifest.json after validating the typed
// bounded schema and secret-free fields.
func (files *SessionFiles) WriteManifest(ctx context.Context, manifest Manifest) error {
	if err := validateManifest(manifest, files); err != nil {
		return err
	}
	return files.writeJSON(ctx, "manifest.json", manifest, maxReportBytes)
}

// WriteSummary atomically writes summary.json and its bounded text view.
func (files *SessionFiles) WriteSummary(ctx context.Context, summary Summary, text string) error {
	if err := validateSummary(summary, files); err != nil {
		return err
	}
	if !utf8.ValidString(text) || len(text) > maxTextReportBytes || strings.ContainsRune(text, '\x00') {
		return fmt.Errorf("validate summary text: invalid or oversized text")
	}
	if err := files.writeJSON(ctx, "summary.json", summary, maxReportBytes); err != nil {
		return err
	}
	return files.writeAtomic(ctx, "summary.txt", []byte(text), maxTextReportBytes)
}

// WriteFindings atomically writes the bounded findings view.
func (files *SessionFiles) WriteFindings(ctx context.Context, findings []FindingReport) error {
	if err := validateFindings(findings, files); err != nil {
		return err
	}
	return files.writeJSON(ctx, "findings.json", findings, maxReportBytes)
}

// WriteFlags atomically writes the bounded flag-candidate view.
func (files *SessionFiles) WriteFlags(ctx context.Context, flags []FlagReport) error {
	if err := validateFlags(flags, files); err != nil {
		return err
	}
	return files.writeJSON(ctx, "flags.json", flags, maxReportBytes)
}

// Reconstruct verifies accepted contained artifact references and atomically
// writes every derived report document. Temporary/orphan files are ignored.
func (files *SessionFiles) Reconstruct(ctx context.Context, input ReportInput, summaryText string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := validateManifest(input.Manifest, files); err != nil {
		return err
	}
	if err := validateSummary(input.Summary, files); err != nil {
		return err
	}
	if input.Summary.TaskID != input.Manifest.TaskID {
		return fmt.Errorf("validate report: manifest and summary task IDs differ")
	}
	if err := validateFindings(input.Findings, files); err != nil {
		return err
	}
	if err := validateFlags(input.Flags, files); err != nil {
		return err
	}
	if err := files.verifyArtifacts(ctx, input.Artifacts); err != nil {
		return err
	}
	return files.commitReportBundle(ctx, input, summaryText)
}

// ReconstructFromRepositories loads only records returned by the accepted
// storage repository interfaces and reconstructs the contained report set.
func (files *SessionFiles) ReconstructFromRepositories(ctx context.Context, source RepositorySource, manifest Manifest, summary Summary, summaryText string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if source.Findings == nil || source.Flags == nil || source.Artifacts == nil {
		return fmt.Errorf("reconstruct report: accepted repository sources are required")
	}
	limit := source.Limit
	if limit <= 0 || limit > 4096 {
		return fmt.Errorf("reconstruct report: repository limit is out of bounds")
	}
	findings, err := source.Findings.ListForTask(ctx, manifest.TaskID, limit)
	if err != nil {
		return fmt.Errorf("read accepted findings: %w", err)
	}
	flags, err := source.Flags.List(ctx, manifest.SessionID, limit)
	if err != nil {
		return fmt.Errorf("read accepted flags: %w", err)
	}
	artifacts, err := source.Artifacts.ListForTask(ctx, manifest.TaskID, limit)
	if err != nil {
		return fmt.Errorf("read accepted artifacts: %w", err)
	}
	input := ReportInput{Manifest: manifest, Summary: summary}
	input.Findings = make([]FindingReport, 0, len(findings))
	for _, record := range findings {
		if record.Finding.SessionID != manifest.SessionID || record.TaskID != manifest.TaskID {
			return fmt.Errorf("read accepted findings: repository returned an out-of-scope record")
		}
		finding := record.Finding
		input.Findings = append(input.Findings, FindingReport{ID: finding.ID, SessionID: finding.SessionID, TaskID: record.TaskID, AnalyzerID: finding.AnalyzerID, Type: finding.Type, Summary: finding.Summary, Detail: finding.Detail, Severity: finding.Severity, SourceArtifactID: finding.SourceArtifactID, SuggestedAction: finding.SuggestedAction, Location: finding.Location, ToolExecutionID: finding.ToolExecutionID, Confidence: finding.Confidence, VerificationStatus: finding.VerificationStatus, Timestamp: finding.Timestamp, Evidence: append([]core.EvidenceRef(nil), finding.Evidence...)})
	}
	input.Flags = make([]FlagReport, 0, len(flags))
	for _, record := range flags {
		if record.SessionID != manifest.SessionID {
			return fmt.Errorf("read accepted flags: repository returned an out-of-scope record")
		}
		input.Flags = append(input.Flags, FlagReport{ID: record.ID, SessionID: record.SessionID, NormalizedValue: record.NormalizedValue, FirstSeen: record.FirstSeen, LastSeen: record.LastSeen, Confidence: record.Confidence, VerificationStatus: record.VerificationStatus, Provenance: append([]storage.ProvenanceRecord(nil), record.Provenance...)})
	}
	input.Artifacts = make([]ArtifactReference, 0, len(artifacts))
	for _, record := range artifacts {
		artifact := record.Artifact
		if artifact.SessionID != manifest.SessionID || artifact.TaskID != manifest.TaskID {
			return fmt.Errorf("read accepted artifacts: repository returned an out-of-scope record")
		}
		input.Artifacts = append(input.Artifacts, ArtifactReference{ID: artifact.ID, RelativePath: artifact.RelativePath, SHA256: artifact.SHA256, SizeBytes: artifact.SizeBytes})
	}
	if input.Summary.FindingCount != len(input.Findings) || input.Summary.FlagCount != len(input.Flags) || input.Summary.ArtifactCount != len(input.Artifacts) {
		return fmt.Errorf("reconstruct report: summary counts do not match accepted records")
	}
	return files.Reconstruct(ctx, input, summaryText)
}

type stagedReportFile struct {
	destination string
	temporary   string
	backup      string
	hadExisting bool
	installed   bool
}

func (files *SessionFiles) commitReportBundle(ctx context.Context, input ReportInput, summaryText string) error {
	manifestBytes, err := json.Marshal(input.Manifest)
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	summaryBytes, err := json.Marshal(input.Summary)
	if err != nil {
		return fmt.Errorf("encode summary: %w", err)
	}
	findingsBytes, err := json.Marshal(input.Findings)
	if err != nil {
		return fmt.Errorf("encode findings: %w", err)
	}
	flagsBytes, err := json.Marshal(input.Flags)
	if err != nil {
		return fmt.Errorf("encode flags: %w", err)
	}
	filesToStage := []struct {
		name  string
		data  []byte
		limit int
	}{
		{"summary.json", append(summaryBytes, '\n'), maxReportBytes},
		{"summary.txt", []byte(summaryText), maxTextReportBytes},
		{"findings.json", append(findingsBytes, '\n'), maxReportBytes},
		{"flags.json", append(flagsBytes, '\n'), maxReportBytes},
		{"manifest.json", append(manifestBytes, '\n'), maxReportBytes},
	}
	staged := make([]stagedReportFile, 0, len(filesToStage))
	cleanup := true
	defer func() {
		if cleanup {
			for index := len(staged) - 1; index >= 0; index-- {
				file := staged[index]
				_ = os.Remove(file.temporary)
				if file.installed {
					_ = os.Remove(file.destination)
				}
				if file.backup != "" {
					_ = os.Rename(file.backup, file.destination)
				}
			}
		}
	}()
	for _, file := range filesToStage {
		if len(file.data) > file.limit || !utf8.Valid(file.data) {
			return fmt.Errorf("encode %s: invalid or oversized content", file.name)
		}
		destination, pathErr := files.containedPath(file.name)
		if pathErr != nil {
			return pathErr
		}
		if outputErr := rejectExistingOutput(destination); outputErr != nil && !os.IsNotExist(outputErr) {
			return outputErr
		}
		temporary, tempErr := files.stageBytes(file.data)
		if tempErr != nil {
			return tempErr
		}
		staged = append(staged, stagedReportFile{destination: destination, temporary: temporary})
	}
	rename := files.renamePath
	if rename == nil {
		rename = os.Rename
	}
	for index := range staged {
		if err := checkContext(ctx); err != nil {
			return err
		}
		_, statErr := os.Lstat(staged[index].destination)
		if statErr == nil {
			backup, backupErr := os.CreateTemp(files.sessionRoot, ".ctfkited-backup-*")
			if backupErr != nil {
				return backupErr
			}
			backupName := backup.Name()
			_ = backup.Close()
			_ = os.Remove(backupName)
			if rename(staged[index].destination, backupName) != nil {
				return fmt.Errorf("backup report %s: rename failed", filepath.Base(staged[index].destination))
			}
			staged[index].backup, staged[index].hadExisting = backupName, true
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("inspect report %s: %w", filepath.Base(staged[index].destination), statErr)
		}
		if rename(staged[index].temporary, staged[index].destination) != nil {
			return fmt.Errorf("replace report %s: rename failed", filepath.Base(staged[index].destination))
		}
		staged[index].installed = true
	}
	for _, file := range staged {
		if file.backup != "" {
			_ = os.Remove(file.backup)
		}
	}
	cleanup = false
	return nil
}

func (files *SessionFiles) stageBytes(data []byte) (string, error) {
	temporary, err := os.CreateTemp(files.sessionRoot, ".ctfkited-report-*")
	if err != nil {
		return "", fmt.Errorf("create staged report: %w", err)
	}
	name := temporary.Name()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		_ = os.Remove(name)
		return "", err
	}
	if n, err := temporary.Write(data); err != nil || n != len(data) {
		_ = temporary.Close()
		_ = os.Remove(name)
		if err == nil {
			err = io.ErrShortWrite
		}
		return "", err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (files *SessionFiles) verifyArtifacts(ctx context.Context, references []ArtifactReference) error {
	for _, reference := range references {
		if err := checkContext(ctx); err != nil {
			return err
		}
		if err := validateArtifactReference(reference); err != nil {
			return err
		}
		path, err := files.containedPath(reference.RelativePath)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("verify artifact %q: %w", reference.ID, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || nlink(info) > 1 || info.Mode().Perm() != 0o600 {
			return fmt.Errorf("verify artifact %q: file is not a private regular file", reference.ID)
		}
		if info.Size() != reference.SizeBytes {
			return fmt.Errorf("verify artifact %q: size mismatch", reference.ID)
		}
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("verify artifact %q: %w", reference.ID, err)
		}
		digest := sha256.New()
		written, copyErr := io.Copy(digest, file)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("verify artifact %q: %w", reference.ID, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("verify artifact %q: %w", reference.ID, closeErr)
		}
		if written != reference.SizeBytes {
			return fmt.Errorf("verify artifact %q: size changed while hashing", reference.ID)
		}
		digestBytes := digest.Sum(nil)
		if !strings.EqualFold(hex.EncodeToString(digestBytes), reference.SHA256) {
			return fmt.Errorf("verify artifact %q: hash mismatch", reference.ID)
		}
	}
	return nil
}

func (files *SessionFiles) writeJSON(ctx context.Context, name string, value any, limit int) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	encoded = append(encoded, '\n')
	return files.writeAtomic(ctx, name, encoded, limit)
}

func (files *SessionFiles) writeAtomic(ctx context.Context, name string, data []byte, limit int) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if files == nil || files.sessionRoot == "" || files.closed {
		return errClosed
	}
	if len(data) > limit || !utf8.Valid(data) {
		return fmt.Errorf("write %s: invalid or oversized content", name)
	}
	destination, err := files.containedPath(name)
	if err != nil {
		return err
	}
	if err := rejectExistingOutput(destination); err != nil && !os.IsNotExist(err) {
		return err
	}
	temporary, err := os.CreateTemp(files.sessionRoot, ".ctfkited-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary %s: %w", name, err)
	}
	temporaryName := temporary.Name()
	cleanup := true
	defer func() {
		_ = temporary.Close()
		if cleanup {
			_ = os.Remove(temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("restrict temporary %s: %w", name, err)
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	n, err := temporary.Write(data)
	if err != nil || n != len(data) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("write temporary %s: %w", name, err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("flush temporary %s: %w", name, err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary %s: %w", name, err)
	}
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := os.Rename(temporaryName, destination); err != nil {
		return fmt.Errorf("replace %s: %w", name, err)
	}
	cleanup = false
	return nil
}

func (files *SessionFiles) containedPath(relative string) (string, error) {
	if err := validateRelativePath(relative); err != nil {
		return "", err
	}
	path := filepath.Join(files.sessionRoot, filepath.FromSlash(relative))
	cleanRoot := filepath.Clean(files.sessionRoot)
	cleanPath := filepath.Clean(path)
	if cleanPath != cleanRoot && !strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator)) {
		return "", errInvalidPath
	}
	if err := rejectSymlinkedParents(cleanRoot, cleanPath); err != nil {
		return "", err
	}
	return cleanPath, nil
}

func rejectSymlinkedParents(root, path string) error {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return errInvalidPath
	}
	parts := strings.Split(relative, string(filepath.Separator))
	current := root
	for _, part := range parts[:len(parts)-1] {
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				return nil
			}
			return fmt.Errorf("inspect contained parent: %w", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("contained parent is not a private directory")
		}
	}
	return nil
}

func validateManifest(manifest Manifest, files *SessionFiles) error {
	if manifest.SchemaVersion != ReportSchemaVersion || manifest.ReportSchemaVersion != ReportSchemaVersion {
		return errUnsupported
	}
	if files == nil || manifest.SessionID != files.sessionID {
		return fmt.Errorf("validate manifest: session ID does not match session files")
	}
	if !files.taskID.IsZero() && manifest.TaskID != files.taskID {
		return fmt.Errorf("validate manifest: task ID does not match session files")
	}
	if manifest.TaskID.IsZero() || !core.IsKnownMode(manifest.Mode) || !core.IsKnownStatus(manifest.CompletionState) {
		return fmt.Errorf("validate manifest: invalid identity, mode, or completion state")
	}
	if manifest.StartedAt.IsZero() || manifest.StartedAt.Location() != time.UTC {
		return fmt.Errorf("validate manifest: start time must be UTC")
	}
	if manifest.EndedAt != nil && (manifest.EndedAt.IsZero() || manifest.EndedAt.Location() != time.UTC || manifest.EndedAt.Before(manifest.StartedAt)) {
		return fmt.Errorf("validate manifest: invalid end time")
	}
	for name, value := range map[string]string{"application_version": manifest.ApplicationVersion, "analyzer_version": manifest.AnalyzerVersion, "input_description": manifest.InputDescription, "platform": manifest.Platform} {
		if err := validateText(name, value, 4096, true); err != nil {
			return err
		}
	}
	for name, value := range map[string]json.RawMessage{"parameters": manifest.Parameters, "limits": manifest.Limits} {
		if len(value) > 0 {
			if len(value) > maxJSONValueBytes || !json.Valid(value) {
				return fmt.Errorf("validate manifest: invalid %s", name)
			}
			if err := validateSafeJSON(value, name); err != nil {
				return err
			}
		}
	}
	for name, value := range map[string]string{"input_sha256": manifest.InputSHA256, "scope_hash": manifest.ScopeHash, "configuration_hash": manifest.ConfigurationHash} {
		if value != "" && (len(value) != sha256.Size*2 || !isHex(value)) {
			return fmt.Errorf("validate manifest: invalid %s", name)
		}
	}
	if len(manifest.ToolVersions) > 64 {
		return fmt.Errorf("validate manifest: too many tool versions")
	}
	for _, version := range manifest.ToolVersions {
		if err := validateText("tool version", version, 1024, true); err != nil {
			return err
		}
	}
	return nil
}

func validateSafeJSON(raw json.RawMessage, name string) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return fmt.Errorf("validate manifest: invalid %s", name)
	}
	if err := walkSafeJSON(value, name, 0, new(int)); err != nil {
		return err
	}
	return nil
}

func walkSafeJSON(value any, name string, depth int, nodes *int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("validate manifest: %s exceeds JSON nesting limit", name)
	}
	*nodes++
	if *nodes > maxJSONNodes {
		return fmt.Errorf("validate manifest: %s exceeds JSON node limit", name)
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if sensitiveJSONKey(key) {
				return fmt.Errorf("validate manifest: %s contains sensitive key %q", name, key)
			}
			if err := walkSafeJSON(child, name, depth+1, nodes); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := walkSafeJSON(child, name, depth+1, nodes); err != nil {
				return err
			}
		}
	}
	return nil
}

func sensitiveJSONKey(key string) bool {
	key = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), " ", "_"))
	for _, sensitive := range []string{"authorization", "cookie", "password", "passwd", "secret", "token", "api_key", "credential", "environment", "env"} {
		if strings.Contains(key, sensitive) {
			return true
		}
	}
	return false
}

func isHex(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateSummary(summary Summary, files *SessionFiles) error {
	if summary.SchemaVersion != ReportSchemaVersion || files == nil || summary.SessionID != files.sessionID || !core.IsKnownStatus(summary.Status) {
		return fmt.Errorf("validate summary: invalid schema, session, or status")
	}
	if !files.taskID.IsZero() && summary.TaskID != files.taskID {
		return fmt.Errorf("validate summary: task ID does not match session files")
	}
	if summary.TaskID.IsZero() || summary.StartedAt.IsZero() || summary.StartedAt.Location() != time.UTC {
		return fmt.Errorf("validate summary: invalid identity or start time")
	}
	if summary.EndedAt != nil && (summary.EndedAt.IsZero() || summary.EndedAt.Location() != time.UTC || summary.EndedAt.Before(summary.StartedAt)) {
		return fmt.Errorf("validate summary: invalid end time")
	}
	if summary.FindingCount < 0 || summary.FlagCount < 0 || summary.ArtifactCount < 0 || summary.WarningCount < 0 || summary.ErrorCount < 0 {
		return fmt.Errorf("validate summary: negative count")
	}
	if len(summary.FindingIDs) > 4096 || len(summary.FlagIDs) > 4096 || len(summary.Warnings) > 256 {
		return fmt.Errorf("validate summary: collection exceeds bounds")
	}
	for _, warning := range summary.Warnings {
		if err := validateText("warning", warning, 4096, true); err != nil {
			return err
		}
	}
	return nil
}

func validateFindings(findings []FindingReport, files *SessionFiles) error {
	if files == nil {
		return errClosed
	}
	if len(findings) > 4096 {
		return fmt.Errorf("validate findings: collection exceeds bounds")
	}
	for _, finding := range findings {
		if finding.ID.IsZero() || finding.SessionID != files.sessionID || finding.TaskID.IsZero() || finding.AnalyzerID.IsZero() || finding.Timestamp.IsZero() || finding.Timestamp.Location() != time.UTC || !core.IsKnownConfidence(finding.Confidence) || !core.IsKnownVerificationStatus(finding.VerificationStatus) {
			return fmt.Errorf("validate findings: invalid finding")
		}
		if !files.taskID.IsZero() && finding.TaskID != files.taskID {
			return fmt.Errorf("validate findings: task ID does not match session files")
		}
		if err := validateText("finding summary", finding.Summary, 4096, true); err != nil {
			return err
		}
		if len(finding.Evidence) > 64 {
			return fmt.Errorf("validate findings: evidence exceeds bounds")
		}
	}
	return nil
}

func validateFlags(flags []FlagReport, files *SessionFiles) error {
	if files == nil {
		return errClosed
	}
	if len(flags) > 4096 {
		return fmt.Errorf("validate flags: collection exceeds bounds")
	}
	for _, flag := range flags {
		if flag.ID == "" || flag.SessionID != files.sessionID || flag.FirstSeen.IsZero() || flag.LastSeen.IsZero() || !core.IsKnownConfidence(flag.Confidence) || !core.IsKnownVerificationStatus(flag.VerificationStatus) {
			return fmt.Errorf("validate flags: invalid flag")
		}
		if flag.LastSeen.Before(flag.FirstSeen) || len(flag.Provenance) > 64 {
			return fmt.Errorf("validate flags: invalid time or provenance")
		}
		if err := validateText("normalized flag", flag.NormalizedValue, 4096, true); err != nil {
			return err
		}
	}
	return nil
}

func validateArtifactReference(reference ArtifactReference) error {
	if reference.ID.IsZero() || reference.SizeBytes < 0 || len(reference.SHA256) != sha256.Size*2 {
		return fmt.Errorf("validate artifact reference: invalid metadata")
	}
	if _, err := hex.DecodeString(reference.SHA256); err != nil {
		return fmt.Errorf("validate artifact reference: invalid hash")
	}
	return validateRelativePath(reference.RelativePath)
}

func validateAbsoluteRoot(root string) error {
	if root == "" || !filepath.IsAbs(root) || strings.ContainsRune(root, '\x00') {
		return fmt.Errorf("reporting root must be an absolute path without NUL")
	}
	return nil
}

func validateSessionID(id core.SessionID) error {
	value := string(id)
	if value == "" || value == "." || value == ".." || len(value) > maxSessionIDBytes || strings.ContainsAny(value, `/\\`) || strings.ContainsRune(value, '\x00') || !utf8.ValidString(value) {
		return fmt.Errorf("invalid session ID")
	}
	return nil
}

func validateRelativePath(value string) error {
	if value == "" || strings.ContainsRune(value, '\x00') || !utf8.ValidString(value) || filepath.IsAbs(value) {
		return errInvalidPath
	}
	clean := filepath.Clean(filepath.FromSlash(value))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.VolumeName(clean) != "" {
		return errInvalidPath
	}
	return nil
}

func validateText(name, value string, limit int, required bool) error {
	if required && value == "" {
		return fmt.Errorf("validate %s: value is required", name)
	}
	if len(value) > limit || !utf8.ValidString(value) || strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("validate %s: invalid or oversized value", name)
	}
	return nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("reporting: context is required")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("reporting: operation cancelled: %w", err)
	}
	return nil
}

func ensurePrivateDirectory(path string, create bool) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && create {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("create private directory: %w", err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return fmt.Errorf("inspect private directory: %w", err)
	}
	// Directory link counts include the mandatory ".." entry and one entry
	// for each child, so values greater than one are normal. Directory hard
	// links are not creatable through the supported Linux filesystem APIs;
	// regular output files are checked separately by nlink.
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return fmt.Errorf("private directory %q has unsafe type or permissions (mode %o, is_dir=%t)", path, info.Mode().Perm(), info.IsDir())
	}
	return nil
}

func ensureContainedDirectory(root, path string, create bool) error {
	cleanRoot := filepath.Clean(root)
	cleanPath := filepath.Clean(path)
	if cleanPath != cleanRoot && !strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator)) {
		return errInvalidPath
	}
	return ensurePrivateDirectory(cleanPath, create)
}

func rejectExistingOutput(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || nlink(info) > 1 || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("output path has unsafe type, link count, or permissions")
	}
	return nil
}

// nlink is not exposed by os.FileInfo on every platform. Linux is the
// supported target; this helper keeps the package portable at compile time.
func nlink(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Nlink)
	}
	return 1
}
