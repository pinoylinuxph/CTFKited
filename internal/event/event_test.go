package event

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func baseEvent(eventType Type, payload Payload) Envelope {
	return Envelope{
		SchemaVersion: SchemaVersion,
		Sequence:      1,
		Type:          eventType,
		Timestamp:     time.Date(2026, time.November, 28, 12, 0, 0, 123000000, time.UTC),
		SessionID:     "session-1",
		TaskID:        "task-1",
		AnalyzerID:    "analyzer-1",
		Message:       "safe message",
		Payload:       payload,
	}
}

func TestEnvelopeValidationRejectsUnsupportedAndMismatchedEvents(t *testing.T) {
	valid := baseEvent(TypeStarted, Payload{Lifecycle: &LifecyclePayload{Status: core.StatusRunning}})
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate(valid) error = %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Envelope)
	}{
		{name: "unsupported schema", mutate: func(event *Envelope) { event.SchemaVersion = 2 }},
		{name: "zero sequence", mutate: func(event *Envelope) { event.Sequence = 0 }},
		{name: "missing subsecond precision", mutate: func(event *Envelope) { event.Timestamp = event.Timestamp.Truncate(time.Second) }},
		{name: "non-UTC timestamp", mutate: func(event *Envelope) { event.Timestamp = event.Timestamp.In(time.FixedZone("offset", 3600)) }},
		{name: "unknown type", mutate: func(event *Envelope) { event.Type = "unknown" }},
		{name: "mismatched payload", mutate: func(event *Envelope) { event.Type = TypeProgress }},
		{name: "multiple payloads", mutate: func(event *Envelope) { event.Payload.Progress = &ProgressPayload{Stage: "stage"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := valid.Clone()
			test.mutate(&event)
			if err := event.Validate(); err == nil {
				t.Fatal("Validate() = nil, want error")
			}
		})
	}
}

func TestArtifactValidationRequiresEnvelopeTask(t *testing.T) {
	event := baseEvent(TypeArtifact, Payload{Artifact: &core.Artifact{
		ID:        "artifact-1",
		SessionID: "session-1",
		TaskID:    "other-task",
	}})
	if err := event.Validate(); err == nil {
		t.Fatal("Validate() = nil, want task identity error")
	}
}

func TestEnvelopePayloadRulesAndJSONContract(t *testing.T) {
	failed := baseEvent(TypeFailed, Payload{Lifecycle: &LifecyclePayload{
		Status: core.StatusFailed,
		Error:  &ErrorPayload{Kind: core.Parser, Message: "parse failed"},
	}})
	if err := failed.Validate(); err != nil {
		t.Fatalf("Validate(failed) error = %v", err)
	}
	encoded, err := json.Marshal(failed)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("json.Marshal() returned empty event")
	}

	completed := baseEvent(TypeCompleted, Payload{Lifecycle: &LifecyclePayload{
		Status: core.StatusCompleted,
		Result: &ResultSummary{Status: core.StatusCompleted, Metrics: map[string]int64{"findings": 1}},
	}})
	if err := completed.Validate(); err != nil {
		t.Fatalf("Validate(completed) error = %v", err)
	}
	completed.Payload.Lifecycle.Result.Status = core.StatusFailed
	if err := completed.Validate(); err != nil {
		t.Fatalf("result status should remain independently valid: %v", err)
	}
}

func TestSanitizeCopiesAndRedactsSensitiveText(t *testing.T) {
	event := baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "credential", Message: "Authorization: Bearer secret-token"}})
	sanitized, err := Sanitize(event)
	if err != nil {
		t.Fatalf("Sanitize() error = %v", err)
	}
	if sanitized.Payload.Warning.Message == event.Payload.Warning.Message {
		t.Fatal("Sanitize() did not redact sensitive text")
	}
	if event.Payload.Warning.Message != "Authorization: Bearer secret-token" {
		t.Fatal("Sanitize() mutated caller-owned event")
	}
	if sanitized.Payload.Warning.Message == "" || sanitized.Payload.Warning.Message == "Authorization: Bearer secret-token" {
		t.Fatalf("sanitized warning = %q, want redacted value", sanitized.Payload.Warning.Message)
	}
	if strings.Contains(sanitized.Payload.Warning.Message, "secret-token") {
		t.Fatalf("sanitized warning = %q, contains leaked credential", sanitized.Payload.Warning.Message)
	}
}

func TestSanitizeRedactsTypedReferenceFields(t *testing.T) {
	event := baseEvent(TypeFinding, Payload{Finding: &core.Finding{
		ID:         "finding-1",
		SessionID:  "session-1",
		AnalyzerID: "analyzer-1",
		Evidence: []core.EvidenceRef{{
			Reference: "Authorization: Bearer secret-token",
			Method:    "cookie: session=secret-cookie",
			Location:  "path=token=secret-path",
		}},
	}})
	sanitized, err := Sanitize(event)
	if err != nil {
		t.Fatalf("Sanitize() error = %v", err)
	}
	for _, value := range []string{
		sanitized.Payload.Finding.Evidence[0].Reference,
		sanitized.Payload.Finding.Evidence[0].Method,
		sanitized.Payload.Finding.Evidence[0].Location,
	} {
		if strings.Contains(value, "secret-") {
			t.Fatalf("sanitized evidence value = %q, contains leaked credential", value)
		}
	}
}

func TestSequencerStartsPerSessionAndIsConcurrentSafe(t *testing.T) {
	sequencer := NewSequencer()
	if got, err := sequencer.Next("session-a"); err != nil || got != 1 {
		t.Fatalf("first sequence = %d, %v; want 1", got, err)
	}
	if got, err := sequencer.Next("session-a"); err != nil || got != 2 {
		t.Fatalf("second sequence = %d, %v; want 2", got, err)
	}
	if got, err := sequencer.Next("session-b"); err != nil || got != 1 {
		t.Fatalf("independent sequence = %d, %v; want 1", got, err)
	}

	const workers = 8
	const perWorker = 25
	values := make(chan uint64, workers*perWorker)
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := 0; index < perWorker; index++ {
				value, err := sequencer.Next("session-concurrent")
				if err != nil {
					t.Errorf("Next() error = %v", err)
					return
				}
				values <- value
			}
		}()
	}
	group.Wait()
	close(values)
	seen := make(map[uint64]struct{}, workers*perWorker)
	for value := range values {
		if _, exists := seen[value]; exists {
			t.Fatalf("duplicate sequence %d", value)
		}
		seen[value] = struct{}{}
	}
	if len(seen) != workers*perWorker {
		t.Fatalf("sequence count = %d, want %d", len(seen), workers*perWorker)
	}
}

func TestSequencerRejectsZeroSession(t *testing.T) {
	if _, err := NewSequencer().Next(""); core.KindOf(err) != core.InvalidInput {
		t.Fatalf("zero-session error kind = %q, want %q", core.KindOf(err), core.InvalidInput)
	}
}
