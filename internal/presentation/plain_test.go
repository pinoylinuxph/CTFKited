package presentation

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

func TestNewPlainPresenterRejectsInvalidOptions(t *testing.T) {
	if _, err := NewPlainPresenter(nil, PlainOptions{}); err == nil {
		t.Fatal("nil writer was accepted")
	}
	if _, err := NewPlainPresenter(io.Discard, PlainOptions{Quiet: true, Verbose: true}); err == nil {
		t.Fatal("quiet and verbose were accepted together")
	}
	if _, err := NewPlainPresenter(io.Discard, PlainOptions{MaxLineBytes: 65 * 1024}); err == nil {
		t.Fatal("oversized line limit was accepted")
	}
}

func TestPlainPresenterRendersEveryEventType(t *testing.T) {
	events := []event.Envelope{
		plainEvent(1, event.TypeStarted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusRunning}}),
		plainEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "scan", Completed: 1, Total: 2, ElapsedMillis: 3}}),
		plainEvent(3, event.TypeMetric, event.Payload{Metric: &event.MetricPayload{Key: "files", Value: 2, Unit: "count"}}),
		plainEvent(4, event.TypeFinding, event.Payload{Finding: &core.Finding{ID: "finding-1", SessionID: "session-1", AnalyzerID: "analyzer-1", Summary: "interesting bytes"}}),
		plainEvent(5, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "optional", Message: "tool unavailable"}}),
		plainEvent(6, event.TypeError, event.Payload{Error: &event.ErrorPayload{Kind: core.Parser, Operation: "parse", Message: "malformed input"}}),
		plainEvent(7, event.TypeArtifact, event.Payload{Artifact: &core.Artifact{ID: "artifact-1", SessionID: "session-1", TaskID: "task-1", RelativePath: "artifacts/sample.bin", MediaType: "application/octet-stream"}}),
		plainEvent(8, event.TypeHeartbeat, event.Payload{Heartbeat: &event.HeartbeatPayload{Stage: "scan", ElapsedMillis: 4}}),
		plainEvent(9, event.TypeCompleted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCompleted}}),
		plainEvent(10, event.TypeFailed, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusFailed, Error: &event.ErrorPayload{Kind: core.Internal, Message: "failed"}}}),
		plainEvent(11, event.TypeCancelled, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCancelled}}),
	}
	var output bytes.Buffer
	presenter, err := NewPlainPresenter(&output, PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, envelope := range events {
		if err := presenter.Deliver(context.Background(), envelope); err != nil {
			t.Fatalf("Deliver(%s) error = %v", envelope.Type, err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	if len(lines) != len(events) {
		t.Fatalf("line count = %d, want %d", len(lines), len(events))
	}
	for _, eventType := range []event.Type{event.TypeStarted, event.TypeProgress, event.TypeMetric, event.TypeFinding, event.TypeWarning, event.TypeError, event.TypeArtifact, event.TypeHeartbeat, event.TypeCompleted, event.TypeFailed, event.TypeCancelled} {
		if !strings.Contains(output.String(), "type="+string(eventType)) {
			t.Errorf("output missing %s: %q", eventType, output.String())
		}
	}
	if strings.ContainsAny(output.String(), "\x1b") {
		t.Fatal("plain output contains ANSI escape")
	}
}

func TestPlainPresenterQuietRetainsErrorsAndTerminalOnly(t *testing.T) {
	var output bytes.Buffer
	presenter, err := NewPlainPresenter(&output, PlainOptions{Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, envelope := range []event.Envelope{
		plainEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "scan"}}),
		plainEvent(2, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "warning", Message: "reduced"}}),
		plainEvent(3, event.TypeError, event.Payload{Error: &event.ErrorPayload{Kind: core.Parser, Message: "bad input"}}),
		plainEvent(4, event.TypeCompleted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCompleted}}),
	} {
		if err := presenter.Deliver(context.Background(), envelope); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(output.String(), "type=progress") || strings.Contains(output.String(), "type=warning") {
		t.Fatalf("quiet output included filtered events: %q", output.String())
	}
	if !strings.Contains(output.String(), "type=error") || !strings.Contains(output.String(), "type=completed") {
		t.Fatalf("quiet output omitted required events: %q", output.String())
	}
	if got := strings.Count(output.String(), "\n"); got != 2 {
		t.Fatalf("quiet line count = %d, want 2", got)
	}
}

func TestPlainPresenterVerboseIsBoundedAndSanitized(t *testing.T) {
	var output bytes.Buffer
	presenter, err := NewPlainPresenter(&output, PlainOptions{Verbose: true, MaxLineBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	envelope := plainEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "credential", Message: "Authorization: Bearer secret-value\n\x1b[31m"}})
	if err := presenter.Deliver(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(output.String(), "\n")
	if len(line) > 512 || !strings.Contains(line, "session=\"session-1\"") || !strings.Contains(line, "analyzer=\"analyzer-1\"") {
		t.Fatalf("verbose output = %q", line)
	}
	if strings.Contains(line, "secret-value") || strings.ContainsRune(line, '\x1b') || strings.Count(output.String(), "\n") != 1 {
		t.Fatalf("verbose output leaked or forged control data: %q", output.String())
	}
}

func TestPlainPresenterRejectsCancelledContextAndWriterFailures(t *testing.T) {
	presenter, err := NewPlainPresenter(&bytes.Buffer{}, PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := presenter.Deliver(cancelled, plainEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Deliver() error = %v", err)
	}
	writeErr := errors.New("writer failed")
	failing, err := NewPlainPresenter(errorWriter{err: writeErr}, PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := failing.Deliver(context.Background(), plainEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); !errors.Is(err, writeErr) {
		t.Fatalf("writer Deliver() error = %v", err)
	}
	short, err := NewPlainPresenter(shortWriter{}, PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := short.Deliver(context.Background(), plainEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "message"}})); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short Deliver() error = %v", err)
	}
}

func TestPlainPresenterSerializesConcurrentWrites(t *testing.T) {
	var output bytes.Buffer
	presenter, err := NewPlainPresenter(&output, PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var group sync.WaitGroup
	group.Add(workers)
	for index := 0; index < workers; index++ {
		go func(sequence int) {
			defer group.Done()
			if err := presenter.Deliver(context.Background(), plainEvent(uint64(sequence+1), event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "stage"}})); err != nil {
				t.Errorf("concurrent Deliver() error = %v", err)
			}
		}(index)
	}
	group.Wait()
	if got := strings.Count(output.String(), "\n"); got != workers {
		t.Fatalf("concurrent line count = %d, want %d", got, workers)
	}
}

func TestPlainPresenterFailureIsolatedFromReliableDelivery(t *testing.T) {
	reliable := &recordingSink{}
	presenter, err := NewPlainPresenter(errorWriter{err: errors.New("presenter disconnected")}, PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 2, PresentationCapacity: 2}, reliable, presenter)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), plainEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "warning", Message: "reduced"}})); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v, reliable path should remain healthy", err)
	}
	if len(reliable.events) != 1 || dispatcher.ReliableError() != nil || dispatcher.PresentationError() == nil {
		t.Fatalf("reliable=%d reliableErr=%v presentationErr=%v", len(reliable.events), dispatcher.ReliableError(), dispatcher.PresentationError())
	}
}

func plainEvent(sequence uint64, eventType event.Type, payload event.Payload) event.Envelope {
	return event.Envelope{SchemaVersion: event.SchemaVersion, Sequence: sequence, Type: eventType, Timestamp: time.Date(2026, 11, 30, 12, 0, int(sequence), 123000000, time.UTC), SessionID: "session-1", TaskID: "task-1", AnalyzerID: "analyzer-1", Message: "message", Payload: payload}
}

type errorWriter struct{ err error }

func (writer errorWriter) Write([]byte) (int, error) { return 0, writer.err }

type shortWriter struct{}

func (shortWriter) Write(value []byte) (int, error) {
	if len(value) == 0 {
		return 0, nil
	}
	return len(value) - 1, nil
}

type recordingSink struct {
	mu     sync.Mutex
	events []event.Envelope
}

func (sink *recordingSink) Deliver(_ context.Context, envelope event.Envelope) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.events = append(sink.events, envelope)
	return nil
}
