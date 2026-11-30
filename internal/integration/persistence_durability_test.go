package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/engine"
	"github.com/pinoylinuxph/ctfkited/internal/event"
	"github.com/pinoylinuxph/ctfkited/internal/reporting"
	"github.com/pinoylinuxph/ctfkited/internal/storage"
)

func TestIncrementalDurabilitySurvivesCloseAndReopen(t *testing.T) {
	state := newIntegrationState(t)
	artifactBytes := []byte("durable artifact")
	artifactPath := filepath.Join(state.files.Root(), "artifacts", "durable.bin")
	if err := os.WriteFile(artifactPath, artifactBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(artifactBytes)
	if err := state.artifacts.Create(context.Background(), storage.ArtifactRecord{Artifact: core.Artifact{ID: "artifact-durable", SessionID: state.session.Session.ID, TaskID: state.session.InitialTask.ID, RelativePath: "artifacts/durable.bin", SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(artifactBytes)), MediaType: "application/octet-stream", Classification: "fixture", ProducingOperation: "integration", Relationship: "source", Timestamp: state.session.Session.StartedAt}}); err != nil {
		t.Fatal(err)
	}
	if err := state.findings.Create(context.Background(), storage.FindingRecord{TaskID: state.session.InitialTask.ID, Finding: core.Finding{ID: "finding-durable", SessionID: state.session.Session.ID, AnalyzerID: state.session.Session.AnalyzerID, Type: "observation", Summary: "durable finding", Confidence: core.ConfidenceHigh, VerificationStatus: core.VerificationObserved, Timestamp: state.session.Session.StartedAt, Evidence: []core.EvidenceRef{{Kind: core.EvidenceArtifact, Reference: "artifact-durable", Method: "integration", Location: "fixture"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := state.flags.UpsertObservation(context.Background(), storage.FlagCandidateObservation{ID: "flag-durable", SessionID: state.session.Session.ID, NormalizedValue: "flag{durable}", OriginalValue: "flag{durable}", SeenAt: state.session.Session.StartedAt, Confidence: core.ConfidenceHigh, VerificationStatus: core.VerificationObserved, Provenance: []storage.ProvenanceRecord{{Kind: core.EvidenceArtifact, Reference: "artifact-durable", Method: "integration", Location: "fixture"}}}); err != nil {
		t.Fatal(err)
	}
	manifest := reporting.Manifest{SchemaVersion: 1, ApplicationVersion: "test", AnalyzerVersion: "1", SessionID: state.session.Session.ID, TaskID: state.session.InitialTask.ID, InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, StartedAt: state.session.Session.StartedAt, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}
	summary := reporting.Summary{SchemaVersion: 1, SessionID: state.session.Session.ID, TaskID: state.session.InitialTask.ID, Status: core.StatusCompleted, FindingCount: 1, FlagCount: 1, ArtifactCount: 1, StartedAt: state.session.Session.StartedAt}
	if err := state.files.ReconstructFromRepositories(context.Background(), reporting.RepositorySource{Findings: state.findings, Flags: state.flags, Artifacts: state.artifacts, Limit: 10}, manifest, summary, "completed\n"); err != nil {
		t.Fatal(err)
	}
	sink := &durableEventSink{db: state.events, files: state.files}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 4}, sink, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), integrationEvent(1, state.session.Session.ID, state.session.InitialTask.ID, event.TypeStarted)); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), integrationEvent(2, state.session.Session.ID, state.session.InitialTask.ID, event.TypeCompleted)); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	endedAt := time.Date(2026, 11, 30, 12, 0, 2, 2, time.UTC)
	if err := state.sessions.UpdateTaskState(context.Background(), storage.TaskStateUpdate{
		ID:      state.session.InitialTask.ID,
		State:   core.StatusCompleted,
		EndedAt: &endedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.sessions.UpdateSessionState(context.Background(), storage.SessionStateUpdate{
		ID:      state.session.Session.ID,
		State:   core.StatusCompleted,
		EndedAt: &endedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.files.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := closeAndReopenDB(t, state)
	defer reopened.Close()
	reopenedEvents, err := storage.NewEventRepository(reopened)
	if err != nil {
		t.Fatal(err)
	}
	events, err := reopenedEvents.List(context.Background(), state.session.Session.ID, 0, 10)
	if err != nil || len(events) != 2 || events[0].Sequence != 1 || events[1].Sequence != 2 {
		t.Fatalf("reopened events = %#v, err = %v", events, err)
	}
	reopenedSessions, err := storage.NewSessionRepository(reopened)
	if err != nil {
		t.Fatal(err)
	}
	reopenedSession, err := reopenedSessions.GetSession(context.Background(), state.session.Session.ID)
	if err != nil || reopenedSession.State != core.StatusCompleted || reopenedSession.EndedAt == nil {
		t.Fatalf("reopened session = %#v, err = %v", reopenedSession, err)
	}
	reopenedTask, err := reopenedSessions.GetTask(context.Background(), state.session.InitialTask.ID)
	if err != nil || reopenedTask.State != core.StatusCompleted || reopenedTask.EndedAt == nil {
		t.Fatalf("reopened task = %#v, err = %v", reopenedTask, err)
	}
	reopenedFindings, _ := storage.NewFindingRepository(reopened)
	reopenedFinding, err := reopenedFindings.Get(context.Background(), "finding-durable")
	if err != nil || reopenedFinding.Finding.ID != "finding-durable" {
		t.Fatalf("reopened finding = %#v, err = %v", reopenedFinding, err)
	}
	reopenedFlags, _ := storage.NewFlagCandidateRepository(reopened)
	if flag, flagErr := reopenedFlags.Get(context.Background(), state.session.Session.ID, "flag-durable"); flagErr != nil || flag.ID != "flag-durable" {
		t.Fatalf("reopened flag = %#v, err = %v", flag, flagErr)
	}
	reopenedArtifacts, _ := storage.NewArtifactRepository(reopened)
	if artifact, artifactErr := reopenedArtifacts.Get(context.Background(), "artifact-durable"); artifactErr != nil || artifact.Artifact.ID != "artifact-durable" {
		t.Fatalf("reopened artifact = %#v, err = %v", artifact, artifactErr)
	}
	for _, name := range []string{"manifest.json", "summary.json", "findings.json", "flags.json"} {
		if _, err := os.Stat(filepath.Join(state.files.Root(), name)); err != nil {
			t.Fatalf("reopened report %s: %v", name, err)
		}
	}
	contents, err := os.ReadFile(filepath.Join(state.files.Root(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL line count = %d, want 2", len(lines))
	}
	for _, line := range lines {
		var envelope event.Envelope
		if err := json.Unmarshal([]byte(line), &envelope); err != nil {
			t.Fatal(err)
		}
		if err := envelope.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCancellationPreservesCommittedEvidenceAndRefusesResume(t *testing.T) {
	state := newIntegrationState(t)
	finding := storage.FindingRecord{TaskID: state.session.InitialTask.ID, Finding: core.Finding{ID: "finding-before-cancel", SessionID: state.session.Session.ID, AnalyzerID: state.session.Session.AnalyzerID, Type: "observation", Summary: "committed before cancellation", Confidence: core.ConfidenceHigh, VerificationStatus: core.VerificationObserved, Timestamp: state.session.Session.StartedAt, Evidence: []core.EvidenceRef{{Kind: core.EvidenceDatabaseRecord, Reference: "fixture", Method: "integration", Location: "before-cancel"}}}}
	if err := state.findings.Create(context.Background(), finding); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := state.findings.Create(cancelled, finding); err == nil {
		t.Fatal("cancelled persistence unexpectedly succeeded")
	}
	if err := state.sessions.UpdateTaskState(context.Background(), storage.TaskStateUpdate{ID: state.session.InitialTask.ID, State: core.StatusCancelled, EndedAt: ptrTime(state.session.Session.StartedAt), ErrorKind: core.Cancelled, ErrorMessage: "cancelled", CancellationReason: "operator"}); err != nil {
		t.Fatal(err)
	}
	if err := state.sessions.UpdateSessionState(context.Background(), storage.SessionStateUpdate{ID: state.session.Session.ID, State: core.StatusPartial, EndedAt: ptrTime(state.session.Session.StartedAt)}); err != nil {
		t.Fatal(err)
	}
	cancelledEvent := integrationEvent(1, state.session.Session.ID, state.session.InitialTask.ID, event.TypeCancelled)
	if err := state.events.Append(context.Background(), cancelledEvent); err != nil {
		t.Fatal(err)
	}
	if err := state.files.AppendEvent(context.Background(), cancelledEvent); err != nil {
		t.Fatal(err)
	}
	if err := state.files.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reporting.NewSessionFiles(filepath.Dir(state.files.Root()), core.SessionID(filepath.Base(state.files.Root()))); err == nil {
		t.Fatal("non-checkpointed session unexpectedly resumed")
	}
	reopened := closeAndReopenDB(t, state)
	defer reopened.Close()
	reopenedFindings, _ := storage.NewFindingRepository(reopened)
	stored, err := reopenedFindings.Get(context.Background(), finding.Finding.ID)
	if err != nil || stored.Finding.ID != finding.Finding.ID {
		t.Fatalf("committed finding after cancellation = %#v, err = %v", stored, err)
	}
	reopenedSessions, _ := storage.NewSessionRepository(reopened)
	storedSession, err := reopenedSessions.GetSession(context.Background(), state.session.Session.ID)
	if err != nil || storedSession.State != core.StatusPartial {
		t.Fatalf("reopened session = %#v, err = %v", storedSession, err)
	}
	storedTask, err := reopenedSessions.GetTask(context.Background(), state.session.InitialTask.ID)
	if err != nil || storedTask.State != core.StatusCancelled {
		t.Fatalf("reopened task = %#v, err = %v", storedTask, err)
	}
	reopenedEvents, _ := storage.NewEventRepository(reopened)
	if cancelledEvents, eventErr := reopenedEvents.List(context.Background(), state.session.Session.ID, 0, 10); eventErr != nil || len(cancelledEvents) != 1 || cancelledEvents[0].Type != event.TypeCancelled {
		t.Fatalf("reopened cancellation events = %#v, err = %v", cancelledEvents, eventErr)
	}
	jsonl, err := os.ReadFile(filepath.Join(state.files.Root(), "events.jsonl"))
	if err != nil || !strings.Contains(string(jsonl), `"type":"cancelled"`) {
		t.Fatalf("cancelled JSONL = %q, err = %v", jsonl, err)
	}
}

func TestInterruptedSessionRejectsTruncatedEventAndRemainsIncomplete(t *testing.T) {
	state := newIntegrationState(t)
	startedEvent := integrationEvent(1, state.session.Session.ID, state.session.InitialTask.ID, event.TypeStarted)
	if err := state.events.Append(context.Background(), startedEvent); err != nil {
		t.Fatal(err)
	}
	if err := state.files.AppendEvent(context.Background(), startedEvent); err != nil {
		t.Fatal(err)
	}
	if err := state.sessions.UpdateTaskState(context.Background(), storage.TaskStateUpdate{ID: state.session.InitialTask.ID, State: core.StatusRunning}); err != nil {
		t.Fatal(err)
	}
	if err := state.sessions.UpdateSessionState(context.Background(), storage.SessionStateUpdate{ID: state.session.Session.ID, State: core.StatusRunning}); err != nil {
		t.Fatal(err)
	}
	if err := state.files.Close(); err != nil {
		t.Fatal(err)
	}
	eventsFile, err := os.OpenFile(filepath.Join(state.files.Root(), "events.jsonl"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eventsFile.WriteString(`{"sequence":2`); err != nil {
		_ = eventsFile.Close()
		t.Fatal(err)
	}
	if err := eventsFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reporting.NewSessionFiles(filepath.Dir(state.files.Root()), state.session.Session.ID, state.session.InitialTask.ID); err == nil {
		t.Fatal("truncated event stream was accepted for resume")
	}
	if _, err := os.Stat(filepath.Join(state.files.Root(), "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("incomplete session has completed manifest, err = %v", err)
	}
	reopened := closeAndReopenDB(t, state)
	defer reopened.Close()
	reopenedSessions, err := storage.NewSessionRepository(reopened)
	if err != nil {
		t.Fatal(err)
	}
	reopenedSession, err := reopenedSessions.GetSession(context.Background(), state.session.Session.ID)
	if err != nil || reopenedSession.State != core.StatusRunning || reopenedSession.EndedAt != nil {
		t.Fatalf("reopened incomplete session = %#v, err = %v", reopenedSession, err)
	}
	reopenedTask, err := reopenedSessions.GetTask(context.Background(), state.session.InitialTask.ID)
	if err != nil || reopenedTask.State != core.StatusRunning || reopenedTask.EndedAt != nil {
		t.Fatalf("reopened incomplete task = %#v, err = %v", reopenedTask, err)
	}
}

func TestFilesystemFailurePreservesSQLiteAndSupportsSafeRetry(t *testing.T) {
	state := newIntegrationState(t)
	if err := state.files.Close(); err != nil {
		t.Fatal(err)
	}
	eventToPersist := integrationEvent(1, state.session.Session.ID, state.session.InitialTask.ID, event.TypeStarted)
	sink := &durableEventSink{db: state.events, files: state.files}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 1}, sink, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), eventToPersist); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Close(context.Background()); err == nil {
		t.Fatal("closed filesystem failure was not returned")
	}
	committedEvents, err := state.events.List(context.Background(), state.session.Session.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(committedEvents) != 1 || committedEvents[0].Sequence != eventToPersist.Sequence {
		t.Fatalf("SQLite events after filesystem failure = %#v", committedEvents)
	}
	storedSession, err := state.sessions.GetSession(context.Background(), state.session.Session.ID)
	if err != nil || storedSession.State != core.StatusPending {
		t.Fatalf("session after filesystem failure = %#v, err = %v", storedSession, err)
	}
	storedTask, err := state.sessions.GetTask(context.Background(), state.session.InitialTask.ID)
	if err != nil || storedTask.State != core.StatusPending {
		t.Fatalf("task after filesystem failure = %#v, err = %v", storedTask, err)
	}
	retryFiles, err := reporting.NewSessionFiles(filepath.Dir(state.files.Root()), state.session.Session.ID, state.session.InitialTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := retryFiles.AppendEvent(context.Background(), eventToPersist); err != nil {
		_ = retryFiles.Close()
		t.Fatal(err)
	}
	if err := retryFiles.Close(); err != nil {
		t.Fatal(err)
	}
	retriedJSONL, err := os.ReadFile(filepath.Join(state.files.Root(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(retriedJSONL), `"type":"started"`) {
		t.Fatalf("retried JSONL = %q", retriedJSONL)
	}
}

func TestMandatoryPersistenceFailureCannotClaimSuccess(t *testing.T) {
	state := newIntegrationState(t)
	sink := &durableEventSink{failAt: 1, failErr: errors.New("injected sqlite failure")}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 1}, sink, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), integrationEvent(1, state.session.Session.ID, state.session.InitialTask.ID, event.TypeStarted)); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Close(context.Background()); err == nil {
		t.Fatal("mandatory sink failure was not returned")
	}
	if dispatcher.ReliableError() == nil {
		t.Fatal("mandatory sink failure was not retained")
	}
	events, err := state.events.List(context.Background(), state.session.Session.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("failed event count = %d, want 0", len(events))
	}
}

func TestEnginePersistenceFailureProducesStructuredNonSuccess(t *testing.T) {
	publisher := failingPublisher{err: errors.New("mandatory persistence failure")}
	analysis, err := engine.New(engine.Config{SessionID: "engine-session", TaskID: "engine-task", AnalyzerID: "forensic", Publisher: publisher, References: integrationReferences{}})
	if err != nil {
		t.Fatal(err)
	}
	outcome, runErr := analysis.Run(context.Background(), func(context.Context) (core.Result, error) {
		return core.Result{Status: core.StatusCompleted}, nil
	})
	if runErr == nil || outcome.Status != core.StatusFailed || outcome.TerminalPublished {
		t.Fatalf("outcome = %#v, error = %v; want structured non-success", outcome, runErr)
	}
}

func ptrTime(value time.Time) *time.Time { return &value }
