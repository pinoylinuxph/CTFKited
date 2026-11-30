package presentation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

func TestNewJSONLPresenterRejectsInvalidOptions(t *testing.T) {
	if _, err := NewJSONLPresenter(nil, io.Discard, JSONLOptions{}); err == nil {
		t.Fatal("nil stdout was accepted")
	}
	if _, err := NewJSONLPresenter(io.Discard, nil, JSONLOptions{}); err == nil {
		t.Fatal("nil stderr was accepted")
	}
	if _, err := NewJSONLPresenter(io.Discard, io.Discard, JSONLOptions{Quiet: true, Verbose: true}); err == nil {
		t.Fatal("quiet and verbose were accepted together")
	}
	if _, err := NewJSONLPresenter(io.Discard, io.Discard, JSONLOptions{MaxLineBytes: maxJSONLLineBytes + 1}); err == nil {
		t.Fatal("oversized line limit was accepted")
	}
}

func TestJSONLPresenterWritesSchemaValidEventsOnly(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	events := []event.Envelope{
		jsonlEvent(1, event.TypeStarted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusRunning}}),
		jsonlEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "scan", Completed: 1, Total: 2}}),
		jsonlEvent(3, event.TypeMetric, event.Payload{Metric: &event.MetricPayload{Key: "files", Value: 2}}),
		jsonlEvent(4, event.TypeFinding, event.Payload{Finding: &core.Finding{ID: "finding-1", SessionID: "session-1", AnalyzerID: "analyzer-1", Summary: "finding"}}),
		jsonlEvent(5, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "optional", Message: "warning"}}),
		jsonlEvent(6, event.TypeError, event.Payload{Error: &event.ErrorPayload{Kind: core.Parser, Message: "error"}}),
		jsonlEvent(7, event.TypeArtifact, event.Payload{Artifact: &core.Artifact{ID: "artifact-1", SessionID: "session-1", TaskID: "task-1", RelativePath: "artifact.bin"}}),
		jsonlEvent(8, event.TypeHeartbeat, event.Payload{Heartbeat: &event.HeartbeatPayload{Stage: "scan"}}),
		jsonlEvent(9, event.TypeCompleted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCompleted}}),
		jsonlEvent(10, event.TypeFailed, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusFailed, Error: &event.ErrorPayload{Kind: core.Internal, Message: "failed"}}}),
		jsonlEvent(11, event.TypeCancelled, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCancelled}}),
	}
	for _, envelope := range events {
		if err := presenter.Deliver(context.Background(), envelope); err != nil {
			t.Fatalf("Deliver(%s) error = %v", envelope.Type, err)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("stdout event delivery wrote diagnostics to stderr: %q", stderr.String())
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != len(events) {
		t.Fatalf("JSONL line count = %d, want %d", len(lines), len(events))
	}
	for index, line := range lines {
		var decoded event.Envelope
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("line %d is not JSON: %v", index, err)
		}
		if err := decoded.Validate(); err != nil {
			t.Fatalf("line %d is not a valid event: %v", index, err)
		}
		if decoded.Type != events[index].Type {
			t.Fatalf("line %d type = %s, want %s", index, decoded.Type, events[index].Type)
		}
	}
	if strings.Contains(stdout.String(), "WARNING") || strings.Contains(stdout.String(), "FINDING") {
		t.Fatalf("stdout contains human presentation labels: %q", stdout.String())
	}
}

func TestJSONLPresenterEscapesControlsAndRedactsDiagnostics(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{Verbose: true})
	if err != nil {
		t.Fatal(err)
	}
	envelope := jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "warning", Message: "line\n\x1b[31m\u0085\u202e"}})
	if err := presenter.Deliver(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stdout.Bytes(), []byte{0x1b}) || bytes.Contains(stdout.Bytes(), []byte{0xc2, 0x85}) {
		t.Fatalf("stdout contains raw control bytes: %q", stdout.Bytes())
	}
	if !strings.Contains(stdout.String(), `\u001b`) || !strings.Contains(stdout.String(), `\u0085`) || !strings.Contains(stdout.String(), `\u202e`) {
		t.Fatalf("stdout did not visibly escape controls: %q", stdout.String())
	}
	var decoded event.Envelope
	line := strings.TrimSuffix(stdout.String(), "\n")
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("escaped control line is not JSON: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("escaped control line is not a valid event: %v", err)
	}
	if err := presenter.WriteDiagnostic(context.Background(), "Authorization: Bearer secret-value\noperator notice"); err != nil {
		t.Fatal(err)
	}
	if stdout.String() == "" || !strings.Contains(stderr.String(), "diagnostic=") || strings.Contains(stderr.String(), "secret-value") || strings.Count(stderr.String(), "\n") != 1 {
		t.Fatalf("stderr diagnostic = %q", stderr.String())
	}
}

func TestJSONLPresenterDiagnosticsAreBoundedAndControlSafe(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	message := strings.Repeat("\x1b\u0085\u202e", maxJSONLDiagnosticBytes)
	if err := presenter.WriteDiagnostic(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 || strings.Count(stderr.String(), "\n") != 1 {
		t.Fatalf("diagnostic streams = stdout=%q stderr-lines=%d", stdout.String(), strings.Count(stderr.String(), "\n"))
	}
	if bytes.Contains(stderr.Bytes(), []byte{0x1b}) || bytes.Contains(stderr.Bytes(), []byte{0xc2, 0x85}) || bytes.Contains(stderr.Bytes(), []byte{0xe2, 0x80, 0xae}) {
		t.Fatalf("diagnostic contains raw control data: %q", stderr.Bytes())
	}
	maxEncodedDiagnostic := maxJSONLDiagnosticBytes*6 + len("diagnostic=\"\"\n")
	if len(stderr.Bytes()) > maxEncodedDiagnostic {
		t.Fatalf("diagnostic length = %d, want <= %d", len(stderr.Bytes()), maxEncodedDiagnostic)
	}
}

func TestJSONLPresenterRejectsInvalidUTF8WithoutOutput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	invalid := jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})
	invalid.Message = string([]byte{0xff, 0xfe})
	if err := presenter.Deliver(context.Background(), invalid); err == nil {
		t.Fatal("invalid UTF-8 event was emitted")
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("invalid UTF-8 produced output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestJSONLPresenterDiagnosticFailuresAreSafe(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := presenter.WriteDiagnostic(cancelled, "cancelled diagnostic"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled diagnostic error = %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("cancelled diagnostic wrote stderr: %q", stderr.String())
	}

	diagnosticErr := errors.New("stderr failed")
	failing, err := NewJSONLPresenter(&stdout, errorWriter{err: diagnosticErr}, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := failing.WriteDiagnostic(context.Background(), "diagnostic"); !errors.Is(err, diagnosticErr) {
		t.Fatalf("stderr failure = %v", err)
	}

	short, err := NewJSONLPresenter(&stdout, shortWriter{}, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := short.WriteDiagnostic(context.Background(), "diagnostic"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short stderr failure = %v", err)
	}
}

func TestJSONLPresenterQuietRetainsSchemaValidErrorAndTerminal(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, envelope := range []event.Envelope{
		jsonlEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "scan"}}),
		jsonlEvent(2, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "warning", Message: "reduced"}}),
		jsonlEvent(3, event.TypeError, event.Payload{Error: &event.ErrorPayload{Kind: core.Parser, Message: "bad input"}}),
		jsonlEvent(4, event.TypeCompleted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCompleted}}),
	} {
		if err := presenter.Deliver(context.Background(), envelope); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("quiet JSONL line count = %d, want 2", len(lines))
	}
	for _, line := range lines {
		var decoded event.Envelope
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatal(err)
		}
		if err := decoded.Validate(); err != nil {
			t.Fatalf("quiet line is not a valid event: %v", err)
		}
		if decoded.Type != event.TypeError && decoded.Type != event.TypeCompleted {
			t.Fatalf("quiet retained %s", decoded.Type)
		}
	}
}

func TestJSONLPresenterRejectsMalformedEventsAndWriteFailures(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	malformed := jsonlEvent(1, event.TypeStarted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusRunning}})
	malformed.SchemaVersion = 2
	if err := presenter.Deliver(context.Background(), malformed); err == nil {
		t.Fatal("unsupported schema event was emitted")
	}
	if stdout.Len() != 0 {
		t.Fatalf("malformed event wrote stdout: %q", stdout.String())
	}
	if err := presenter.Deliver(nil, jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); err == nil {
		t.Fatal("nil Deliver context was accepted")
	}
	if err := presenter.WriteDiagnostic(nil, "diagnostic"); err == nil {
		t.Fatal("nil diagnostic context was accepted")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := presenter.Deliver(cancelled, jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Deliver() error = %v", err)
	}
	large, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{MaxLineBytes: 256})
	if err != nil {
		t.Fatal(err)
	}
	largeEvent := jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: strings.Repeat("x", 4096)}})
	if err := large.Deliver(context.Background(), largeEvent); err == nil {
		t.Fatal("oversized event was emitted")
	}
	writeErr := errors.New("stdout failed")
	failing, err := NewJSONLPresenter(errorWriter{err: writeErr}, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := failing.Deliver(context.Background(), jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); !errors.Is(err, writeErr) {
		t.Fatalf("stdout failure = %v", err)
	}
	short, err := NewJSONLPresenter(shortWriter{}, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := short.Deliver(context.Background(), jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short stdout failure = %v", err)
	}
}

func TestJSONLPresenterSerializesConcurrentWrites(t *testing.T) {
	var stdout, stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(&stdout, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var group sync.WaitGroup
	group.Add(workers)
	for index := 0; index < workers; index++ {
		go func(sequence int) {
			defer group.Done()
			if err := presenter.Deliver(context.Background(), jsonlEvent(uint64(sequence+1), event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "stage"}})); err != nil {
				t.Errorf("concurrent Deliver() error = %v", err)
			}
		}(index)
	}
	group.Wait()
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != workers {
		t.Fatalf("concurrent JSONL line count = %d, want %d", len(lines), workers)
	}
	for _, line := range lines {
		var decoded event.Envelope
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("concurrent line is not JSON: %v", err)
		}
	}
}

func TestJSONLPresenterFailureIsolatedFromReliableDelivery(t *testing.T) {
	reliable := &jsonlRecordingSink{}
	var stderr bytes.Buffer
	presenter, err := NewJSONLPresenter(errorWriter{err: errors.New("stdout disconnected")}, &stderr, JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 2, PresentationCapacity: 2}, reliable, presenter)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), jsonlEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "warning", Message: "reduced"}})); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if len(reliable.events) != 1 || dispatcher.ReliableError() != nil || dispatcher.PresentationError() == nil {
		t.Fatalf("reliable=%d reliableErr=%v presentationErr=%v", len(reliable.events), dispatcher.ReliableError(), dispatcher.PresentationError())
	}
}

func jsonlEvent(sequence uint64, eventType event.Type, payload event.Payload) event.Envelope {
	return event.Envelope{SchemaVersion: event.SchemaVersion, Sequence: sequence, Type: eventType, Timestamp: time.Date(2026, 11, 30, 12, 0, int(sequence), 123000000, time.UTC), SessionID: "session-1", TaskID: "task-1", AnalyzerID: "analyzer-1", Message: "message", Payload: payload}
}

type jsonlRecordingSink struct {
	mu     sync.Mutex
	events []event.Envelope
}

func (sink *jsonlRecordingSink) Deliver(_ context.Context, envelope event.Envelope) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.events = append(sink.events, envelope)
	return nil
}
