package storage

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	eventcontract "github.com/pinoylinuxph/ctfkited/internal/event"
)

func TestEventRepositoryPersistsSanitizedReliableEvents(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewEventRepository(db)
	if err != nil {
		t.Fatalf("NewEventRepository() error = %v", err)
	}
	envelope := eventcontract.Envelope{
		SchemaVersion: eventcontract.SchemaVersion,
		Sequence:      1,
		Type:          eventcontract.TypeStarted,
		Timestamp:     evidenceTestTime(1),
		SessionID:     session.Session.ID,
		TaskID:        session.InitialTask.ID,
		AnalyzerID:    session.Session.AnalyzerID,
		Message:       "token=secret-value",
		Payload: eventcontract.Payload{
			Lifecycle: &eventcontract.LifecyclePayload{Status: core.StatusRunning},
		},
	}
	if err := repository.Append(context.Background(), envelope); err != nil {
		t.Fatalf("Append() error = %v", err)
	}
	events, err := repository.List(context.Background(), session.Session.ID, 0, 10)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(events) != 1 || events[0].Sequence != 1 || events[0].Message != "token=[REDACTED]" {
		t.Fatalf("events = %#v, want one sanitized event", events)
	}
	if err := repository.Append(context.Background(), envelope); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("duplicate Append() error = %v, kind = %s; want invalid sequence", err, core.KindOf(err))
	}
	coalescible := envelope
	coalescible.Sequence = 2
	coalescible.Type = eventcontract.TypeProgress
	coalescible.Payload = eventcontract.Payload{Progress: &eventcontract.ProgressPayload{Stage: "scan"}}
	if err := repository.Append(context.Background(), coalescible); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("coalescible Append() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func TestEventRepositoryPaginatesAndBoundsStoredPayloads(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewEventRepository(db)
	if err != nil {
		t.Fatalf("NewEventRepository() error = %v", err)
	}
	for sequence := uint64(1); sequence <= 3; sequence++ {
		envelope := eventcontract.Envelope{
			SchemaVersion: eventcontract.SchemaVersion,
			Sequence:      sequence,
			Type:          eventcontract.TypeStarted,
			Timestamp:     evidenceTestTime(int(sequence)),
			SessionID:     session.Session.ID,
			TaskID:        session.InitialTask.ID,
			AnalyzerID:    session.Session.AnalyzerID,
			Message:       "started",
			Payload: eventcontract.Payload{
				Lifecycle: &eventcontract.LifecyclePayload{Status: core.StatusRunning},
			},
		}
		if err := repository.Append(context.Background(), envelope); err != nil {
			t.Fatalf("Append(%d) error = %v", sequence, err)
		}
	}
	events, err := repository.List(context.Background(), session.Session.ID, 1, 2)
	if err != nil || len(events) != 2 || events[0].Sequence != 2 || events[1].Sequence != 3 {
		t.Fatalf("List(after=1, limit=2) = %#v, error = %v; want sequences 2 and 3", events, err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repository.List(cancelled, session.Session.ID, 0, 10); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled List() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
	invalid := eventcontract.Envelope{
		SchemaVersion: 99,
		Sequence:      4,
		Type:          eventcontract.TypeStarted,
		Timestamp:     evidenceTestTime(4),
		SessionID:     session.Session.ID,
		TaskID:        session.InitialTask.ID,
		AnalyzerID:    session.Session.AnalyzerID,
		Message:       "started",
		Payload:       eventcontract.Payload{Lifecycle: &eventcontract.LifecyclePayload{Status: core.StatusRunning}},
	}
	if err := repository.Append(context.Background(), invalid); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("invalid schema Append() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	invalid.SchemaVersion = eventcontract.SchemaVersion
	invalid.AnalyzerID = "other-analyzer"
	if err := repository.Append(context.Background(), invalid); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("invalid task identity Append() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	invalid.AnalyzerID = session.Session.AnalyzerID
	invalid.Timestamp = invalid.Timestamp.Truncate(time.Second)
	if err := repository.Append(context.Background(), invalid); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("invalid timestamp Append() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if _, err := db.Exec("UPDATE events SET payload_json = ? WHERE session_id = ? AND sequence = ?", strings.Repeat("x", maxRepositoryJSONBytes+1), session.Session.ID, 1); err != nil {
		t.Fatalf("corrupt event update: %v", err)
	}
	if _, err := repository.List(context.Background(), session.Session.ID, 0, 10); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("oversized stored event error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func TestFindingRepositoryPersistsEvidenceAndSanitizesFields(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewFindingRepository(db)
	if err != nil {
		t.Fatalf("NewFindingRepository() error = %v", err)
	}
	record := FindingRecord{
		TaskID: session.InitialTask.ID,
		Finding: core.Finding{
			ID:                 "finding-1",
			SessionID:          session.Session.ID,
			AnalyzerID:         session.Session.AnalyzerID,
			Type:               "credential-observation",
			Summary:            "Authorization: Bearer secret-value",
			Detail:             "token=secret-detail",
			Confidence:         core.ConfidenceMedium,
			VerificationStatus: core.VerificationUnverified,
			Timestamp:          evidenceTestTime(2),
			Evidence: []core.EvidenceRef{{
				Kind:      core.EvidenceArtifact,
				Reference: "artifact-1",
				Method:    "header token=secret-method",
				Location:  "offset 4",
			}},
		},
	}
	if err := repository.Create(context.Background(), record); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	stored, err := repository.Get(context.Background(), record.Finding.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if strings.Contains(stored.Finding.Summary, "secret-value") || strings.Contains(stored.Finding.Detail, "secret-detail") || strings.Contains(stored.Finding.Evidence[0].Method, "secret-method") {
		t.Fatalf("stored finding leaked sensitive values: %#v", stored)
	}
	if stored.Finding.ID != record.Finding.ID || stored.TaskID != record.TaskID || len(stored.Finding.Evidence) != 1 {
		t.Fatalf("stored finding = %#v, want identity and evidence", stored)
	}
	stored.Finding.Evidence[0].Reference = "mutated"
	again, err := repository.Get(context.Background(), record.Finding.ID)
	if err != nil {
		t.Fatalf("second Get() error = %v", err)
	}
	if again.Finding.Evidence[0].Reference == "mutated" {
		t.Fatal("finding evidence was not defensively copied")
	}
}

func TestFindingRepositoryRejectsRelationshipsAndCancellation(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewFindingRepository(db)
	if err != nil {
		t.Fatalf("NewFindingRepository() error = %v", err)
	}
	record := testFindingRecord(session)
	record.TaskID = "missing-task"
	if err := repository.Create(context.Background(), record); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("orphan finding error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM findings").Scan(&count); err != nil {
		t.Fatalf("finding count: %v", err)
	}
	if count != 0 {
		t.Fatalf("finding count = %d, want rollback", count)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := repository.Create(cancelled, testFindingRecord(session)); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled Create() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
}

func TestFindingRepositoryOrdersBoundsAndRollsBackConflicts(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewFindingRepository(db)
	if err != nil {
		t.Fatalf("NewFindingRepository() error = %v", err)
	}
	first := testFindingRecord(session)
	first.Finding.ID = "finding-b"
	first.Finding.Timestamp = evidenceTestTime(1)
	second := testFindingRecord(session)
	second.Finding.ID = "finding-a"
	second.Finding.Timestamp = evidenceTestTime(1)
	for _, record := range []FindingRecord{first, second} {
		if err := repository.Create(context.Background(), record); err != nil {
			t.Fatalf("Create(%s) error = %v", record.Finding.ID, err)
		}
	}
	findings, err := repository.List(context.Background(), session.Session.ID, 1)
	if err != nil || len(findings) != 1 || findings[0].Finding.ID != "finding-a" {
		t.Fatalf("List(limit=1) = %#v, error = %v; want earliest finding", findings, err)
	}
	taskFindings, err := repository.ListForTask(context.Background(), session.InitialTask.ID, 10)
	if err != nil || len(taskFindings) != 2 {
		t.Fatalf("ListForTask() = %#v, error = %v; want both task findings", taskFindings, err)
	}
	duplicate := first
	duplicate.Finding.Summary = "duplicate"
	if err := repository.Create(context.Background(), duplicate); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("duplicate finding error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	if err := repository.Create(context.Background(), testFindingRecord(session)); err != nil {
		t.Fatalf("retry Create() error = %v", err)
	}
	otherSession := testOtherSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), otherSession); err != nil {
		t.Fatalf("CreateSessionBundle(other) error = %v", err)
	}
	if _, err := db.Exec(`INSERT INTO artifacts
        (id, session_id, task_id, relative_path, sha256, size_bytes, media_type,
         classification, producing_operation, relationship, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"artifact-foreign", otherSession.Session.ID, otherSession.InitialTask.ID, "foreign.bin", "hash", 1,
		"application/octet-stream", "unknown", "test", "input", formatRepositoryTime(evidenceTestTime(1))); err != nil {
		t.Fatalf("foreign artifact insert: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions
        (id, session_id, task_id, adapter, tool, version, arguments_json, started_at, sandbox_profile)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"tool-foreign", otherSession.Session.ID, otherSession.InitialTask.ID, "test", "test", "1", "{}",
		formatRepositoryTime(evidenceTestTime(1)), "none"); err != nil {
		t.Fatalf("foreign tool execution insert: %v", err)
	}
	foreignReference := testFindingRecord(session)
	foreignReference.Finding.ID = "finding-foreign-reference"
	foreignReference.Finding.SourceArtifactID = "artifact-foreign"
	if err := repository.Create(context.Background(), foreignReference); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("foreign artifact relationship error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	foreignReference.Finding.ID = "finding-foreign-tool"
	foreignReference.Finding.SourceArtifactID = ""
	foreignReference.Finding.ToolExecutionID = "tool-foreign"
	if err := repository.Create(context.Background(), foreignReference); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("foreign tool relationship error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if err := repository.Create(context.Background(), FindingRecord{
		TaskID: session.InitialTask.ID,
		Finding: core.Finding{
			ID:                 "finding-oversized",
			SessionID:          session.Session.ID,
			AnalyzerID:         session.Session.AnalyzerID,
			Type:               "observation",
			Summary:            strings.Repeat("x", maxRepositoryTextBytes+1),
			Confidence:         core.ConfidenceLow,
			VerificationStatus: core.VerificationObserved,
			Timestamp:          evidenceTestTime(4),
			Evidence:           []core.EvidenceRef{{Kind: core.EvidenceArtifact, Reference: "artifact", Method: "read", Location: "0"}},
		},
	}); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("oversized finding error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if _, err := db.Exec("UPDATE findings SET evidence_json = ? WHERE id = ?", strings.Repeat("x", maxRepositoryJSONBytes+1), first.Finding.ID); err != nil {
		t.Fatalf("corrupt finding update: %v", err)
	}
	if _, err := repository.Get(context.Background(), first.Finding.ID); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("oversized stored finding error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func TestFlagCandidateRepositoryMergesProvenanceAndGatesVerification(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewFlagCandidateRepository(db)
	if err != nil {
		t.Fatalf("NewFlagCandidateRepository() error = %v", err)
	}
	first := FlagCandidateObservation{
		ID:                 "candidate-1",
		SessionID:          session.Session.ID,
		NormalizedValue:    "flag{example}",
		OriginalValue:      "FLAG{example}",
		SeenAt:             evidenceTestTime(1),
		Confidence:         core.ConfidenceLow,
		VerificationStatus: core.VerificationUnverified,
		Provenance: []ProvenanceRecord{{
			Kind: core.EvidenceArtifact, Reference: "artifact-1", Method: "strings", Location: "offset 1",
		}},
	}
	stored, err := repository.UpsertObservation(context.Background(), first)
	if err != nil {
		t.Fatalf("first UpsertObservation() error = %v", err)
	}
	if stored.FirstSeen != first.SeenAt || stored.LastSeen != first.SeenAt {
		t.Fatalf("first candidate times = %#v, want observation time", stored)
	}
	second := first
	second.SeenAt = evidenceTestTime(3)
	second.Confidence = core.ConfidenceHigh
	second.VerificationStatus = core.VerificationVerifiedLocal
	second.Provenance = append(second.Provenance, ProvenanceRecord{Kind: core.EvidenceTransformation, Reference: "transform-1", Method: "base64", Location: "stage 2"})
	stored, err = repository.UpsertObservation(context.Background(), second)
	if err != nil {
		t.Fatalf("second UpsertObservation() error = %v", err)
	}
	if stored.Confidence != core.ConfidenceHigh || stored.VerificationStatus != core.VerificationVerifiedLocal || len(stored.Provenance) != 2 || !stored.LastSeen.Equal(second.SeenAt) {
		t.Fatalf("merged candidate = %#v, want confidence/provenance merge", stored)
	}
	links, err := repository.ListProvenance(context.Background(), session.Session.ID, first.ID, 10)
	if err != nil || len(links) != 2 {
		t.Fatalf("ListProvenance() = %#v, error = %v; want two links", links, err)
	}
	if err := repository.MarkOperatorVerified(context.Background(), session.Session.ID, first.ID); err != nil {
		t.Fatalf("MarkOperatorVerified() error = %v", err)
	}
	verified, err := repository.Get(context.Background(), session.Session.ID, first.ID)
	if err != nil || verified.VerificationStatus != core.VerificationOperatorVerified {
		t.Fatalf("verified candidate = %#v, error = %v; want operator-verified", verified, err)
	}
	second.VerificationStatus = core.VerificationOperatorVerified
	if _, err := repository.UpsertObservation(context.Background(), second); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("implicit operator verification error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func TestFlagCandidateRepositoryRejectsDuplicateLinksAndCancelledContext(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewFlagCandidateRepository(db)
	if err != nil {
		t.Fatalf("NewFlagCandidateRepository() error = %v", err)
	}
	observation := testCandidateObservation(session)
	observation.Provenance = append(observation.Provenance, observation.Provenance[0])
	if _, err := repository.UpsertObservation(context.Background(), observation); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("duplicate provenance error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repository.UpsertObservation(cancelled, testCandidateObservation(session)); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled UpsertObservation() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
}

func TestFlagCandidateRepositoryOrdersConflictsCopiesAndSerializes(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewFlagCandidateRepository(db)
	if err != nil {
		t.Fatalf("NewFlagCandidateRepository() error = %v", err)
	}
	first := testCandidateObservation(session)
	first.ID = "candidate-ordered"
	first.NormalizedValue = "flag{ordered}"
	first.OriginalValue = "FLAG{ordered}"
	first.SeenAt = evidenceTestTime(3)
	first.Confidence = core.ConfidenceHigh
	if _, err := repository.UpsertObservation(context.Background(), first); err != nil {
		t.Fatalf("first UpsertObservation() error = %v", err)
	}
	earlier := first
	earlier.SeenAt = evidenceTestTime(1)
	earlier.OriginalValue = "older-original"
	earlier.Confidence = core.ConfidenceLow
	merged, err := repository.UpsertObservation(context.Background(), earlier)
	if err != nil || !merged.FirstSeen.Equal(earlier.SeenAt) || !merged.LastSeen.Equal(first.SeenAt) || merged.Confidence != core.ConfidenceHigh || merged.OriginalValue != first.OriginalValue {
		t.Fatalf("out-of-order merge = %#v, error = %v; want bounded merge", merged, err)
	}
	second := testCandidateObservation(session)
	second.ID = "candidate-second"
	second.NormalizedValue = "flag{second}"
	second.SeenAt = evidenceTestTime(2)
	if _, err := repository.UpsertObservation(context.Background(), second); err != nil {
		t.Fatalf("second UpsertObservation() error = %v", err)
	}
	otherSession := testOtherSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), otherSession); err != nil {
		t.Fatalf("CreateSessionBundle(other) error = %v", err)
	}
	otherObservation := first
	otherObservation.ID = "candidate-other-session"
	otherObservation.SessionID = otherSession.Session.ID
	if _, err := repository.UpsertObservation(context.Background(), otherObservation); err != nil {
		t.Fatalf("other-session UpsertObservation() error = %v", err)
	}
	otherCandidates, err := repository.List(context.Background(), otherSession.Session.ID, 10)
	if err != nil || len(otherCandidates) != 1 || otherCandidates[0].ID != otherObservation.ID {
		t.Fatalf("other-session List() = %#v, error = %v; want isolated candidate", otherCandidates, err)
	}
	candidates, err := repository.List(context.Background(), session.Session.ID, 1)
	if err != nil || len(candidates) != 1 || candidates[0].ID != first.ID {
		t.Fatalf("List(limit=1) = %#v, error = %v; want most recent candidate", candidates, err)
	}
	merged.Provenance[0].Reference = "mutated"
	stored, err := repository.Get(context.Background(), session.Session.ID, first.ID)
	if err != nil || stored.Provenance[0].Reference == "mutated" {
		t.Fatalf("candidate defensive copy = %#v, error = %v", stored, err)
	}
	conflict := earlier
	conflict.ID = "candidate-conflict"
	if _, err := repository.UpsertObservation(context.Background(), conflict); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("normalized identity conflict = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM flag_candidates WHERE session_id = ?", session.Session.ID).Scan(&count); err != nil {
		t.Fatalf("candidate count: %v", err)
	}
	if count != 2 {
		t.Fatalf("candidate count = %d, want two after conflict rollback", count)
	}
	var group sync.WaitGroup
	errorsCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := repository.UpsertObservation(context.Background(), first)
			errorsCh <- err
		}()
	}
	group.Wait()
	close(errorsCh)
	for err := range errorsCh {
		if err != nil {
			t.Fatalf("concurrent UpsertObservation() error = %v", err)
		}
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM flag_candidates WHERE session_id = ? AND normalized_value = ?", session.Session.ID, first.NormalizedValue).Scan(&count); err != nil {
		t.Fatalf("deduplicated candidate count: %v", err)
	}
	if count != 1 {
		t.Fatalf("deduplicated candidate count = %d, want one", count)
	}
	if _, err := db.Exec("UPDATE flag_candidates SET provenance_json = ? WHERE id = ?", strings.Repeat("x", maxRepositoryJSONBytes+1), first.ID); err != nil {
		t.Fatalf("corrupt candidate update: %v", err)
	}
	if _, err := repository.Get(context.Background(), session.Session.ID, first.ID); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("oversized stored candidate error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func newTestSessionRepository(db *sql.DB) *SessionRepository {
	repository, _ := NewSessionRepository(db)
	return repository
}

func testFindingRecord(session SessionBundle) FindingRecord {
	return FindingRecord{
		TaskID: session.InitialTask.ID,
		Finding: core.Finding{
			ID:                 "finding-rollback",
			SessionID:          session.Session.ID,
			AnalyzerID:         session.Session.AnalyzerID,
			Type:               "observation",
			Summary:            "summary",
			Confidence:         core.ConfidenceLow,
			VerificationStatus: core.VerificationObserved,
			Timestamp:          evidenceTestTime(2),
			Evidence: []core.EvidenceRef{{
				Kind: core.EvidenceArtifact, Reference: "artifact", Method: "read", Location: "0",
			}},
		},
	}
}

func testCandidateObservation(session SessionBundle) FlagCandidateObservation {
	return FlagCandidateObservation{
		ID:                 "candidate-cancel",
		SessionID:          session.Session.ID,
		NormalizedValue:    "flag{cancel}",
		OriginalValue:      "flag{cancel}",
		SeenAt:             evidenceTestTime(1),
		Confidence:         core.ConfidenceLow,
		VerificationStatus: core.VerificationObserved,
		Provenance: []ProvenanceRecord{{
			Kind: core.EvidenceArtifact, Reference: "artifact", Method: "read", Location: "0",
		}},
	}
}

func testOtherSessionBundle() SessionBundle {
	bundle := testSessionBundle()
	bundle.Session.ID = "session-2"
	bundle.Session.OutputDirectory = "/tmp/ctfkited-results/session-2"
	bundle.InitialTask.ID = "task-2"
	bundle.InitialTask.SessionID = bundle.Session.ID
	for index := range bundle.Analyzers {
		bundle.Analyzers[index].SessionID = bundle.Session.ID
	}
	bundle.Configuration.SessionID = bundle.Session.ID
	return bundle
}

func evidenceTestTime(second int) time.Time {
	return time.Date(2026, time.November, 29, 12, 0, second, 123456789, time.UTC)
}
