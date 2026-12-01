package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/pinoylinuxph/ctfkited/internal/event"
	"github.com/pinoylinuxph/ctfkited/internal/presentation"
	"github.com/pinoylinuxph/ctfkited/internal/tui"
)

func TestPresentationBoundaryNonTTYAndStreamIsolation(t *testing.T) {
	caps := tui.TerminalCapabilities{}
	factoryCalls := 0
	runtime, err := tui.NewRuntime(tui.RuntimeConfig{
		Mode:         tui.OutputModeAuto,
		Capabilities: &caps,
		ProgramFactory: func(tea.Model, ...tea.ProgramOption) tui.Program {
			factoryCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	selection, err := runtime.Prepare()
	if err != nil || selection != tui.OutputModePlain {
		t.Fatalf("auto selection = %q, err = %v; want plain", selection, err)
	}

	forced, err := tui.NewRuntime(tui.RuntimeConfig{
		Mode:         tui.OutputModeTUI,
		Capabilities: &caps,
		ProgramFactory: func(tea.Model, ...tea.ProgramOption) tui.Program {
			factoryCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := forced.Run(context.Background(), integrationTeaModel{}, func(tui.CancelIntent) {}); err == nil {
		t.Fatal("forced TUI on non-TTY succeeded")
	}
	if factoryCalls != 0 {
		t.Fatalf("program factory calls = %d, want 0 before TUI preflight", factoryCalls)
	}

	warning := presentationBoundaryEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "optional", Message: "reduced capability"}})
	var plainOutput bytes.Buffer
	plain, err := presentation.NewPlainPresenter(&plainOutput, presentation.PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Deliver(context.Background(), warning); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(plainOutput.String(), "\x1b") || !strings.Contains(plainOutput.String(), "type=warning") {
		t.Fatalf("plain output = %q", plainOutput.String())
	}

	var stdout, stderr bytes.Buffer
	jsonPresenter, err := presentation.NewJSONLPresenter(&stdout, &stderr, presentation.JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonPresenter.Deliver(context.Background(), warning); err != nil {
		t.Fatal(err)
	}
	if err := jsonPresenter.WriteDiagnostic(context.Background(), "Authorization: Bearer test-secret"); err != nil {
		t.Fatal(err)
	}
	var decoded event.Envelope
	line := strings.TrimSpace(stdout.String())
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("JSONL stdout is not JSON: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("JSONL stdout is not a valid event: %v", err)
	}
	if strings.Contains(stdout.String(), "diagnostic") || strings.Contains(stderr.String(), "test-secret") {
		t.Fatalf("stream isolation failed: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), `diagnostic="Authorization=[REDACTED]"`) || len(stderr.Bytes()) > 8*1024 {
		t.Fatalf("diagnostic was not bounded/redacted: %q", stderr.String())
	}
}

func TestPresentationBoundaryEventStressAndReliableIsolation(t *testing.T) {
	reliable := &boundaryRecordingSink{}
	presentationSink := &boundaryRecordingSink{}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{
		ReliableCapacity:     64,
		PresentationCapacity: 8,
	}, reliable, presentationSink)
	if err != nil {
		t.Fatal(err)
	}
	const reliableCount = 32
	for sequence := uint64(1); sequence <= 512; sequence++ {
		progress := presentationBoundaryEvent(sequence, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: fmt.Sprintf("stage-%d", sequence), Completed: int64(sequence)}})
		if err := dispatcher.Publish(context.Background(), progress); err != nil {
			t.Fatalf("progress publish %d: %v", sequence, err)
		}
	}
	for sequence := uint64(513); sequence < 513+reliableCount; sequence++ {
		warning := presentationBoundaryEvent(sequence, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "stress", Message: "reliable"}})
		if err := dispatcher.Publish(context.Background(), warning); err != nil {
			t.Fatalf("reliable publish %d: %v", sequence, err)
		}
	}
	closeContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := dispatcher.Close(closeContext); err != nil {
		t.Fatalf("dispatcher close = %v", err)
	}
	if got := reliable.Count(); got != reliableCount {
		t.Fatalf("reliable event count = %d, want %d", got, reliableCount)
	}
	progressCount, warningCount := 0, 0
	for _, delivered := range presentationSink.Events() {
		switch delivered.Type {
		case event.TypeProgress:
			progressCount++
		case event.TypeWarning:
			warningCount++
		}
	}
	if progressCount > 512 {
		t.Fatalf("presentation progress count = %d, exceeds published bound", progressCount)
	}
	if warningCount > reliableCount {
		t.Fatalf("presentation warning count = %d, exceeds published reliable bound %d", warningCount, reliableCount)
	}
	if total := presentationSink.Count(); total > 512+reliableCount {
		t.Fatalf("presentation event count = %d, exceeds published bound %d", total, 512+reliableCount)
	}
}

func TestPresentationBoundarySlowAndBrokenSinksAreIsolated(t *testing.T) {
	slow := &boundaryBlockingSink{started: make(chan struct{}), stopped: make(chan struct{})}
	reliable := &boundaryRecordingSink{}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{
		ReliableCapacity:     4,
		PresentationCapacity: 1,
	}, reliable, slow)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "slow"}})); err != nil {
		t.Fatal(err)
	}
	select {
	case <-slow.started:
	case <-time.After(time.Second):
		t.Fatal("presentation sink did not start")
	}
	if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(2, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "reliable", Message: "must continue"}})); err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(3); sequence <= 32; sequence++ {
		if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(sequence, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: fmt.Sprintf("pressure-%d", sequence), Completed: int64(sequence)}})); err != nil {
			t.Fatalf("pressure publish %d: %v", sequence, err)
		}
	}
	if dispatcher.PresentationError() == nil {
		t.Fatal("presentation pressure was not recorded")
	}
	if !waitForBoundaryCount(reliable, 1, time.Second) {
		t.Fatal("reliable delivery was blocked by slow presentation")
	}
	closeContext, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	closeErr := dispatcher.Close(closeContext)
	cancel()
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Fatalf("slow dispatcher close = %v, want bounded deadline", closeErr)
	}
	select {
	case <-slow.stopped:
	case <-time.After(time.Second):
		t.Fatal("slow presentation worker did not stop after cancellation")
	}

	var stderr bytes.Buffer
	jsonPresenter, err := presentation.NewJSONLPresenter(alwaysErrorWriter{err: io.ErrClosedPipe}, &stderr, presentation.JSONLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reliable = &boundaryRecordingSink{}
	dispatcher, err = event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 2, PresentationCapacity: 2}, reliable, jsonPresenter)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(3, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "broken", Message: "writer"}})); err != nil {
		t.Fatal(err)
	}
	closeContext, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := dispatcher.Close(closeContext); err != nil {
		t.Fatal(err)
	}
	if reliable.Count() != 1 || dispatcher.PresentationError() == nil {
		t.Fatalf("broken presenter isolation: reliable=%d presentation_error=%v", reliable.Count(), dispatcher.PresentationError())
	}

	plainPresenter, err := presentation.NewPlainPresenter(alwaysErrorWriter{err: syscall.EPIPE}, presentation.PlainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reliable = &boundaryRecordingSink{}
	dispatcher, err = event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 2, PresentationCapacity: 2}, reliable, plainPresenter)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(4, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "broken-plain", Message: "writer"}})); err != nil {
		t.Fatal(err)
	}
	closeContext, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := dispatcher.Close(closeContext); err != nil {
		t.Fatal(err)
	}
	if reliable.Count() != 1 {
		t.Fatalf("broken plain presenter blocked reliable delivery: %d", reliable.Count())
	}
	if presentationErr := dispatcher.PresentationError(); presentationErr == nil || len(presentationErr.Error()) > 2048 || strings.Contains(presentationErr.Error(), "writer") {
		t.Fatalf("broken plain diagnostic = %v", presentationErr)
	}
}

func TestPresentationBoundaryCoalescingReplacement(t *testing.T) {
	sink := &boundaryGateSink{started: make(chan struct{}), release: make(chan struct{})}
	dispatcher, err := event.NewDispatcher(context.Background(), event.DispatcherConfig{ReliableCapacity: 2, PresentationCapacity: 1}, &boundaryRecordingSink{}, sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "same", Completed: 1}})); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.started:
	case <-time.After(time.Second):
		t.Fatal("gated presentation sink did not start")
	}
	if err := dispatcher.Publish(context.Background(), presentationBoundaryEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "same", Completed: 2}})); err != nil {
		t.Fatal(err)
	}
	close(sink.release)
	if !waitForGateCount(sink, 2, time.Second) {
		t.Fatalf("coalesced delivery count = %d, want 2", sink.Count())
	}
	events := sink.Events()
	if events[1].Payload.Progress == nil || events[1].Payload.Progress.Completed != 2 {
		t.Fatalf("coalesced event = %#v, want latest value", events[1].Payload.Progress)
	}
	closeContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := dispatcher.Close(closeContext); err != nil {
		t.Fatal(err)
	}
}

func presentationBoundaryEvent(sequence uint64, eventType event.Type, payload event.Payload) event.Envelope {
	return event.Envelope{
		SchemaVersion: event.SchemaVersion,
		Sequence:      sequence,
		Type:          eventType,
		Timestamp:     time.Date(2026, 12, 1, 12, 0, 0, int(sequence), time.UTC),
		SessionID:     "presentation-session",
		TaskID:        "presentation-task",
		AnalyzerID:    "presentation-analyzer",
		Message:       string(eventType),
		Payload:       payload,
	}
}

type integrationTeaModel struct{}

func (integrationTeaModel) Init() tea.Cmd                       { return nil }
func (integrationTeaModel) Update(tea.Msg) (tea.Model, tea.Cmd) { return integrationTeaModel{}, nil }
func (integrationTeaModel) View() string                        { return "" }

type boundaryRecordingSink struct {
	mu     sync.Mutex
	events []event.Envelope
}

func (sink *boundaryRecordingSink) Deliver(ctx context.Context, envelope event.Envelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sink.mu.Lock()
	sink.events = append(sink.events, envelope)
	sink.mu.Unlock()
	return nil
}

func (sink *boundaryRecordingSink) Count() int {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return len(sink.events)
}

func (sink *boundaryRecordingSink) Events() []event.Envelope {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return append([]event.Envelope(nil), sink.events...)
}

func waitForBoundaryCount(sink *boundaryRecordingSink, want int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if sink.Count() >= want {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return sink.Count() >= want
}

type boundaryBlockingSink struct {
	started  chan struct{}
	stopped  chan struct{}
	once     sync.Once
	stopOnce sync.Once
}

type boundaryGateSink struct {
	mu      sync.Mutex
	events  []event.Envelope
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (sink *boundaryGateSink) Deliver(ctx context.Context, envelope event.Envelope) error {
	sink.once.Do(func() { close(sink.started) })
	select {
	case <-sink.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	sink.mu.Lock()
	sink.events = append(sink.events, envelope)
	sink.mu.Unlock()
	return nil
}

func (sink *boundaryGateSink) Count() int {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return len(sink.events)
}

func (sink *boundaryGateSink) Events() []event.Envelope {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return append([]event.Envelope(nil), sink.events...)
}

func waitForGateCount(sink *boundaryGateSink, want int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if sink.Count() >= want {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return sink.Count() >= want
}

func (sink *boundaryBlockingSink) Deliver(ctx context.Context, _ event.Envelope) error {
	sink.once.Do(func() { close(sink.started) })
	<-ctx.Done()
	sink.stopOnce.Do(func() { close(sink.stopped) })
	return ctx.Err()
}

type alwaysErrorWriter struct{ err error }

func (writer alwaysErrorWriter) Write([]byte) (int, error) { return 0, writer.err }
