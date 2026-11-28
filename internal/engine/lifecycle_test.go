package engine

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

type recordingPublisher struct {
	mu       sync.Mutex
	events   []event.Envelope
	failType event.Type
	failErr  error
}

func (publisher *recordingPublisher) Publish(_ context.Context, envelope event.Envelope) error {
	publisher.mu.Lock()
	defer publisher.mu.Unlock()
	if err := envelope.Validate(); err != nil {
		return err
	}
	publisher.events = append(publisher.events, envelope.Clone())
	if envelope.Type == publisher.failType {
		return publisher.failErr
	}
	return nil
}

func (publisher *recordingPublisher) snapshot() []event.Envelope {
	publisher.mu.Lock()
	defer publisher.mu.Unlock()
	return append([]event.Envelope(nil), publisher.events...)
}

func newTestEngine(t *testing.T, publisher Publisher, timeout time.Duration) *Engine {
	t.Helper()
	engine, err := New(Config{
		SessionID:  "session",
		TaskID:     "task",
		AnalyzerID: "analyzer",
		Timeout:    timeout,
		Publisher:  publisher,
		References: testReferences{findings: map[core.FindingID]bool{"finding-1": true}},
		Clock:      func() time.Time { return time.Unix(100, 1).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestRunCompletedAndPartialLifecycle(t *testing.T) {
	publisher := &recordingPublisher{}
	engine := newTestEngine(t, publisher, 0)
	outcome, err := engine.Run(context.Background(), func(context.Context) (core.Result, error) {
		return partialResult(), core.NewError(core.PartialAnalysis, "optional stage", "optional stage failed", nil, false)
	})
	if err == nil || core.KindOf(err) != core.PartialAnalysis {
		t.Fatalf("Run error = %v, want partial-analysis error", err)
	}
	if outcome.Status != core.StatusPartial || !outcome.TerminalPublished {
		t.Fatalf("outcome = %+v, want published partial outcome", outcome)
	}
	events := publisher.snapshot()
	if len(events) != 2 || events[0].Type != event.TypeStarted || events[1].Type != event.TypeCompleted {
		t.Fatalf("events = %#v, want started and completed", events)
	}
	if events[1].Payload.Lifecycle.Result.Status != core.StatusPartial {
		t.Fatalf("terminal status = %q, want partial", events[1].Payload.Lifecycle.Result.Status)
	}
}

func TestRunPropagatesCancellationAndPublishesOneTerminal(t *testing.T) {
	publisher := &recordingPublisher{}
	engine := newTestEngine(t, publisher, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	outcome, err := engine.Run(ctx, func(operationContext context.Context) (core.Result, error) {
		cancel()
		<-operationContext.Done()
		return core.Result{Status: core.StatusCancelled}, operationContext.Err()
	})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context cancellation", err)
	}
	if !outcome.IsCancellation() || outcome.Status != core.StatusCancelled {
		t.Fatalf("outcome = %+v, want cancelled", outcome)
	}
	events := publisher.snapshot()
	if len(events) != 2 || events[1].Type != event.TypeCancelled {
		t.Fatalf("events = %#v, want exactly one cancelled terminal", events)
	}
}

func TestRunTimeoutMapsToFailedTimeout(t *testing.T) {
	publisher := &recordingPublisher{}
	engine := newTestEngine(t, publisher, time.Millisecond)
	outcome, err := engine.Run(context.Background(), func(operationContext context.Context) (core.Result, error) {
		<-operationContext.Done()
		return core.Result{}, operationContext.Err()
	})
	if err == nil || core.KindOf(err) != core.Timeout {
		t.Fatalf("Run error = %v, want timeout", err)
	}
	if outcome.Status != core.StatusFailed || outcome.TerminalEvent != event.TypeFailed {
		t.Fatalf("outcome = %+v, want failed timeout", outcome)
	}
	events := publisher.snapshot()
	if len(events) != 2 || events[1].Type != event.TypeFailed {
		t.Fatalf("events = %#v, want failed terminal", events)
	}
}

func TestRunRejectsContradictoryResult(t *testing.T) {
	publisher := &recordingPublisher{}
	engine := newTestEngine(t, publisher, 0)
	outcome, err := engine.Run(context.Background(), func(context.Context) (core.Result, error) {
		return core.Result{Status: core.StatusCompleted}, errors.New("unexpected")
	})
	if err == nil || core.KindOf(err) != core.Internal {
		t.Fatalf("Run error = %v, want internal validation failure", err)
	}
	if outcome.Status != core.StatusFailed {
		t.Fatalf("status = %q, want failed", outcome.Status)
	}
	if events := publisher.snapshot(); len(events) != 2 || events[1].Type != event.TypeFailed {
		t.Fatalf("events = %#v, want one failed terminal", events)
	}
}

func TestRunTerminalPublishFailureDoesNotRetry(t *testing.T) {
	publisher := &recordingPublisher{failType: event.TypeCompleted, failErr: core.NewError(core.Database, "event delivery", "sink failed", nil, false)}
	engine := newTestEngine(t, publisher, 0)
	outcome, err := engine.Run(context.Background(), func(context.Context) (core.Result, error) {
		return core.Result{Status: core.StatusCompleted}, nil
	})
	if err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("Run error = %v, want terminal sink failure", err)
	}
	if outcome.TerminalPublished || outcome.TerminalError == nil {
		t.Fatalf("outcome = %+v, want one failed terminal publication", outcome)
	}
	events := publisher.snapshot()
	if len(events) != 2 || events[1].Type != event.TypeCompleted {
		t.Fatalf("events = %#v, want exactly one terminal publish attempt", events)
	}
}

func TestRunPassesContextValueToOperation(t *testing.T) {
	type contextKey string
	publisher := &recordingPublisher{}
	engine := newTestEngine(t, publisher, 0)
	ctx := context.WithValue(context.Background(), contextKey("request"), "present")
	_, err := engine.Run(ctx, func(operationContext context.Context) (core.Result, error) {
		if operationContext.Value(contextKey("request")) != "present" {
			t.Fatal("engine did not propagate caller context values")
		}
		return core.Result{Status: core.StatusCompleted}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRunRejectsSecondInvocation(t *testing.T) {
	publisher := &recordingPublisher{}
	engine := newTestEngine(t, publisher, 0)
	operation := func(context.Context) (core.Result, error) {
		return core.Result{Status: core.StatusCompleted}, nil
	}
	if _, err := engine.Run(context.Background(), operation); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Run(context.Background(), operation); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("second Run error = %v, want invalid-input error", err)
	}
	if events := publisher.snapshot(); len(events) != 2 {
		t.Fatalf("events = %#v, want one start and one terminal", events)
	}
}
