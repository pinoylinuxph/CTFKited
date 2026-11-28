package event

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

type recordingSink struct {
	mu     sync.Mutex
	events []Envelope
	err    error
}

type blockingSink struct {
	started chan struct{}
	stopped chan struct{}
	once    sync.Once
}

func (sink *blockingSink) Deliver(ctx context.Context, _ Envelope) error {
	sink.once.Do(func() { close(sink.started) })
	<-ctx.Done()
	close(sink.stopped)
	return ctx.Err()
}

func (sink *recordingSink) Deliver(_ context.Context, event Envelope) error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.events = append(sink.events, event)
	return sink.err
}

func (sink *recordingSink) snapshot() []Envelope {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return append([]Envelope(nil), sink.events...)
}

func TestDispatcherDeliversReliableEventsAndIsolatesPresentationFailure(t *testing.T) {
	reliable := &recordingSink{}
	presentation := &recordingSink{err: errors.New("presenter disconnected")}
	dispatcher, err := NewDispatcher(context.Background(), DispatcherConfig{ReliableCapacity: 4, PresentationCapacity: 4}, reliable, presentation)
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}
	event := baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "reduced", Message: "optional tool unavailable"}})
	if err := dispatcher.Publish(context.Background(), event); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	if err := dispatcher.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if len(reliable.snapshot()) != 1 {
		t.Fatalf("reliable events = %d, want 1", len(reliable.snapshot()))
	}
	if dispatcher.PresentationError() == nil {
		t.Fatal("PresentationError() = nil, want isolated presenter error")
	}
}

func TestDispatcherReliableSinkFailureIsReported(t *testing.T) {
	sink := &recordingSink{err: errors.New("durable sink failed")}
	dispatcher, err := NewDispatcher(context.Background(), DispatcherConfig{ReliableCapacity: 1}, sink, nil)
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}
	event := baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "code", Message: "message"}})
	if err := dispatcher.Publish(context.Background(), event); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	if err := dispatcher.Close(context.Background()); err == nil {
		t.Fatal("Close() = nil, want reliable sink error")
	}
	if dispatcher.ReliableError() == nil {
		t.Fatal("ReliableError() = nil, want sink error")
	}
}

func TestDispatcherReliableBackpressureHonorsContext(t *testing.T) {
	sink := &blockingSink{started: make(chan struct{}), stopped: make(chan struct{})}
	dispatcher, err := NewDispatcher(context.Background(), DispatcherConfig{ReliableCapacity: 1}, sink, nil)
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}
	event := baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "code", Message: "message"}})
	if err := dispatcher.Publish(context.Background(), event); err != nil {
		t.Fatalf("first Publish() error = %v", err)
	}
	select {
	case <-sink.started:
	case <-time.After(time.Second):
		t.Fatal("sink did not receive first event")
	}
	if err := dispatcher.Publish(context.Background(), event); err != nil {
		t.Fatalf("second Publish() error = %v", err)
	}
	publishContext, cancel := context.WithCancel(context.Background())
	cancel()
	if err := dispatcher.Publish(publishContext, event); !errors.Is(err, context.Canceled) {
		t.Fatalf("third Publish() error = %v, want context cancellation", err)
	}
	closeContext, closeCancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer closeCancel()
	if err := dispatcher.Close(closeContext); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close() error = %v, want deadline", err)
	}
	select {
	case <-sink.stopped:
	case <-time.After(time.Second):
		t.Fatal("blocked sink was not cancelled")
	}
}

func TestCoalescerReplacesKeyedUpdatesWithinBound(t *testing.T) {
	queue := newCoalescer(1)
	first := baseEvent(TypeProgress, Payload{Progress: &ProgressPayload{Stage: "scan", Completed: 1, Total: 10}})
	second := first.Clone()
	second.Payload.Progress.Completed = 9
	if !queue.add(first) || !queue.add(second) {
		t.Fatal("coalescer rejected replacement")
	}
	got, ok := queue.pop()
	if !ok || got.Payload.Progress.Completed != 9 {
		t.Fatalf("coalesced value = %#v, want latest update", got.Payload.Progress)
	}
	if _, ok := queue.pop(); ok {
		t.Fatal("coalescer retained stale update")
	}
}

func TestDispatcherRejectsInvalidConstructionAndClose(t *testing.T) {
	if _, err := NewDispatcher(context.Background(), DispatcherConfig{ReliableCapacity: 1}, nil, nil); err == nil {
		t.Fatal("NewDispatcher(nil sink) = nil error, want error")
	}
	sink := &recordingSink{}
	dispatcher, err := NewDispatcher(context.Background(), DispatcherConfig{ReliableCapacity: 1, PresentationCapacity: 1}, sink, nil)
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}
	if err := dispatcher.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := dispatcher.Publish(context.Background(), baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "code", Message: "message"}})); core.KindOf(err) != core.Cancelled {
		t.Fatalf("Publish(after Close) kind = %q, want %q", core.KindOf(err), core.Cancelled)
	}
}

func TestDispatcherRejectsPublishAfterParentCancellation(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	reliable := &recordingSink{}
	dispatcher, err := NewDispatcher(parent, DispatcherConfig{ReliableCapacity: 1}, reliable, nil)
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}
	cancel()
	event := baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "code", Message: "message"}})
	if err := dispatcher.Publish(context.Background(), event); !errors.Is(err, context.Canceled) {
		t.Fatalf("Publish() error = %v, want context cancellation", err)
	}
	if err := dispatcher.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestDispatcherCloseCancelsBlockedSink(t *testing.T) {
	sink := &blockingSink{started: make(chan struct{}), stopped: make(chan struct{})}
	dispatcher, err := NewDispatcher(context.Background(), DispatcherConfig{ReliableCapacity: 1}, sink, nil)
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}
	event := baseEvent(TypeWarning, Payload{Warning: &WarningPayload{Code: "code", Message: "message"}})
	if err := dispatcher.Publish(context.Background(), event); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	select {
	case <-sink.started:
	case <-time.After(time.Second):
		t.Fatal("sink did not receive event")
	}
	closeContext, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := dispatcher.Close(closeContext); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close() error = %v, want deadline", err)
	}
	select {
	case <-sink.stopped:
	case <-time.After(time.Second):
		t.Fatal("blocked sink was not cancelled")
	}
}
