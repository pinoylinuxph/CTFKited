package core

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestKnownModelVocabularies(t *testing.T) {
	if !IsKnownMode(ModeSafe) || !IsKnownMode(ModeActive) || !IsKnownMode(ModeSandbox) {
		t.Error("known execution modes were not recognized")
	}
	if IsKnownMode("unknown") {
		t.Error("unknown execution mode was recognized")
	}
	if !IsKnownStatus(StatusPending) || !IsKnownStatus(StatusRunning) || !IsKnownStatus(StatusCompleted) || !IsKnownStatus(StatusPartial) || !IsKnownStatus(StatusFailed) || !IsKnownStatus(StatusCancelled) {
		t.Error("known lifecycle statuses were not recognized")
	}
	if IsKnownStatus("unknown") {
		t.Error("unknown lifecycle status was recognized")
	}
	if !IsKnownConfidence(ConfidenceLow) || !IsKnownConfidence(ConfidenceMedium) || !IsKnownConfidence(ConfidenceHigh) {
		t.Error("known confidence values were not recognized")
	}
	if IsKnownConfidence("unknown") {
		t.Error("unknown confidence value was recognized")
	}
	if !IsKnownVerificationStatus(VerificationObserved) || !IsKnownVerificationStatus(VerificationHeuristic) || !IsKnownVerificationStatus(VerificationUnverified) || !IsKnownVerificationStatus(VerificationVerifiedLocal) || !IsKnownVerificationStatus(VerificationOperatorVerified) {
		t.Error("known verification statuses were not recognized")
	}
	if IsKnownVerificationStatus("unknown") {
		t.Error("unknown verification status was recognized")
	}
	if !IsKnownEvidenceKind(EvidenceArtifact) || !IsKnownEvidenceKind(EvidenceByteRange) || !IsKnownEvidenceKind(EvidenceHTTPResponse) || !IsKnownEvidenceKind(EvidenceToolLog) || !IsKnownEvidenceKind(EvidenceTransformation) || !IsKnownEvidenceKind(EvidenceDatabaseRecord) {
		t.Error("known evidence kinds were not recognized")
	}
	if IsKnownEvidenceKind("unknown") {
		t.Error("unknown evidence kind was recognized")
	}
}

func TestFindingAndArtifactJSONContracts(t *testing.T) {
	timestamp := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)

	finding := Finding{}
	finding.ID = "finding-1"
	finding.SessionID = "session-1"
	finding.AnalyzerID = "forensic"
	finding.Type = "embedded-content"
	finding.Summary = "Embedded ZIP signature found"
	finding.Confidence = ConfidenceHigh
	finding.VerificationStatus = VerificationObserved
	finding.Timestamp = timestamp
	finding.Evidence = []EvidenceRef{}
	finding.Evidence = append(finding.Evidence, EvidenceRef{Kind: EvidenceByteRange, Reference: "artifact-1", Method: "signature scan", Location: "offset 42"})

	artifact := Artifact{}
	artifact.ID = "artifact-1"
	artifact.SessionID = "session-1"
	artifact.TaskID = "task-1"
	artifact.RelativePath = "artifacts/input.bin"
	artifact.SHA256 = "abc123"
	artifact.SizeBytes = 42
	artifact.MediaType = "application/octet-stream"
	artifact.Classification = "binary"
	artifact.ProducingOperation = "forensic"
	artifact.Relationship = "input"
	artifact.Timestamp = timestamp

	values := []any{finding, artifact}
	for _, value := range values {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("json.Marshal() error = %v", err)
		}
		fields := map[string]json.RawMessage{}
		if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		for _, key := range []string{"id", "session_id", "timestamp"} {
			if _, ok := fields[key]; !ok {
				t.Errorf("JSON field %q missing from %s", key, encoded)
			}
		}
	}
}

func TestResultReferencesAcceptedRecordsWithoutSerializingCauses(t *testing.T) {
	result := Result{}
	result.Status = StatusPartial
	result.Metrics = map[string]int64{"files_processed": 1}
	result.FindingIDs = []FindingID{"finding-1"}
	result.ArtifactIDs = []ArtifactID{"artifact-1"}
	result.Warnings = []string{"optional tool unavailable"}
	result.Causes = append(result.Causes, NewError(PartialAnalysis, "analyze", "partial analysis", errors.New("technical detail"), true))

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if string(encoded) == "" {
		t.Fatal("json.Marshal() returned empty output")
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	for _, key := range []string{"status", "metrics", "finding_ids", "artifact_ids", "warnings"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("JSON field %q missing from %s", key, encoded)
		}
	}
	if _, ok := fields["causes"]; ok {
		t.Errorf("JSON unexpectedly contains causes: %s", encoded)
	}
	if got := result.Causes[0].Error(); got != "partial analysis" {
		t.Errorf("safe cause message = %q, want %q", got, "partial analysis")
	}
}
