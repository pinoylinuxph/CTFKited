package event

import (
	"context"
	"errors"
	"sync"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

var (
	// ErrClosed indicates that a dispatcher no longer accepts events.
	ErrClosed = errors.New("event dispatcher is closed")
	// ErrPresentationBackpressure indicates that a presentation update was
	// dropped or replaced because its bounded path was full.
	ErrPresentationBackpressure = errors.New("presentation event queue is full")
)

// Sink receives already validated, sanitized event copies.
type Sink interface {
	Deliver(context.Context, Envelope) error
}

// DispatcherConfig controls fixed queue capacities.
type DispatcherConfig struct {
	ReliableCapacity     int
	PresentationCapacity int
}

// Dispatcher routes reliable events through a mandatory bounded path and
// presentation/coalescible updates through an independent bounded path.
type Dispatcher struct {
	ctx               context.Context
	cancel            context.CancelFunc
	stop              chan struct{}
	stopOnce          sync.Once
	done              chan struct{}
	reliableSink      Sink
	presentationSink  Sink
	reliableQueue     chan Envelope
	presentationQueue chan Envelope
	coalescer         *coalescer
	mu                sync.Mutex
	closed            bool
	reliableErr       error
	presentationErr   error
	workers           sync.WaitGroup
}

// NewDispatcher constructs an explicitly owned bounded dispatcher.
func NewDispatcher(parent context.Context, config DispatcherConfig, reliableSink Sink, presentationSink Sink) (*Dispatcher, error) {
	if parent == nil {
		return nil, invalid("event dispatcher", "parent context is required")
	}
	if reliableSink == nil {
		return nil, invalid("event dispatcher", "reliable sink is required")
	}
	if config.ReliableCapacity <= 0 || config.PresentationCapacity < 0 {
		return nil, invalid("event dispatcher", "queue capacities are invalid")
	}
	dispatcherContext, cancel := context.WithCancel(parent)
	dispatcher := &Dispatcher{
		ctx:               dispatcherContext,
		cancel:            cancel,
		stop:              make(chan struct{}),
		done:              make(chan struct{}),
		reliableSink:      reliableSink,
		presentationSink:  presentationSink,
		reliableQueue:     make(chan Envelope, config.ReliableCapacity),
		presentationQueue: make(chan Envelope, config.PresentationCapacity),
	}
	if presentationSink != nil && config.PresentationCapacity > 0 {
		dispatcher.coalescer = newCoalescer(config.PresentationCapacity)
	}
	dispatcher.workers.Add(1)
	go dispatcher.runReliable()
	if presentationSink != nil && config.PresentationCapacity > 0 {
		dispatcher.workers.Add(1)
		go dispatcher.runPresentation()
	}
	go func() {
		dispatcher.workers.Wait()
		close(dispatcher.done)
	}()
	return dispatcher, nil
}

// Publish validates, sanitizes, and queues one event. Reliable events honor
// context-aware backpressure; presentation delivery is isolated and may
// coalesce or report a presentation-only queue error.
func (dispatcher *Dispatcher) Publish(ctx context.Context, event Envelope) error {
	if dispatcher == nil {
		return core.NewError(core.Internal, "event delivery", "event dispatcher is nil", nil, false)
	}
	if ctx == nil {
		return invalid("event delivery", "publish context is required")
	}
	sanitized, err := Sanitize(event)
	if err != nil {
		return err
	}
	select {
	case <-dispatcher.ctx.Done():
		return dispatcher.ctx.Err()
	default:
	}
	dispatcher.mu.Lock()
	closed := dispatcher.closed
	reliableErr := dispatcher.reliableErr
	dispatcher.mu.Unlock()
	if closed {
		return core.NewError(core.Cancelled, "event delivery", ErrClosed.Error(), ErrClosed, false)
	}
	if reliableErr != nil {
		return reliableErr
	}
	if sanitized.Type.Reliability() == Reliable {
		select {
		case dispatcher.reliableQueue <- sanitized:
		case <-ctx.Done():
			return ctx.Err()
		case <-dispatcher.ctx.Done():
			return dispatcher.ctx.Err()
		case <-dispatcher.stop:
			return dispatcher.reliableFailure()
		}
	}
	return dispatcher.enqueuePresentation(sanitized)
}

// ReliableError reports the first mandatory sink failure, if any.
func (dispatcher *Dispatcher) ReliableError() error {
	if dispatcher == nil {
		return ErrClosed
	}
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	return dispatcher.reliableErr
}

// PresentationError reports the first isolated presentation-path failure.
func (dispatcher *Dispatcher) PresentationError() error {
	if dispatcher == nil {
		return ErrClosed
	}
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	return dispatcher.presentationErr
}

// Close stops acceptance, drains queued work according to the bounded close
// policy, and waits for owned workers until ctx expires.
func (dispatcher *Dispatcher) Close(ctx context.Context) error {
	if dispatcher == nil {
		return nil
	}
	if ctx == nil {
		return invalid("event delivery", "close context is required")
	}
	dispatcher.mu.Lock()
	dispatcher.closed = true
	dispatcher.mu.Unlock()
	dispatcher.stopOnce.Do(func() { close(dispatcher.stop) })
	select {
	case <-dispatcher.done:
		return dispatcher.ReliableError()
	case <-ctx.Done():
		dispatcher.cancel()
		return ctx.Err()
	}
}

func (dispatcher *Dispatcher) runReliable() {
	defer dispatcher.workers.Done()
	for {
		select {
		case event := <-dispatcher.reliableQueue:
			if err := dispatcher.reliableSink.Deliver(dispatcher.ctx, event); err != nil {
				dispatcher.mu.Lock()
				dispatcher.reliableErr = core.NewError(core.Internal, "reliable event delivery", "mandatory event sink failed", err, false)
				dispatcher.mu.Unlock()
				return
			}
		case <-dispatcher.stop:
			for {
				select {
				case event := <-dispatcher.reliableQueue:
					if err := dispatcher.reliableSink.Deliver(dispatcher.ctx, event); err != nil {
						dispatcher.mu.Lock()
						dispatcher.reliableErr = core.NewError(core.Internal, "reliable event delivery", "mandatory event sink failed", err, false)
						dispatcher.mu.Unlock()
						return
					}
				default:
					return
				}
			}
		case <-dispatcher.ctx.Done():
			return
		}
	}
}

func (dispatcher *Dispatcher) runPresentation() {
	defer dispatcher.workers.Done()
	for {
		select {
		case event := <-dispatcher.presentationQueue:
			dispatcher.deliverPresentation(event)
		case <-dispatcher.coalescer.signal:
			dispatcher.drainCoalesced()
		case <-dispatcher.stop:
			dispatcher.drainPresentation()
			return
		case <-dispatcher.ctx.Done():
			return
		}
	}
}

func (dispatcher *Dispatcher) enqueuePresentation(event Envelope) error {
	if dispatcher.presentationSink == nil || dispatcher.coalescer == nil {
		return nil
	}
	select {
	case <-dispatcher.ctx.Done():
		return dispatcher.ctx.Err()
	default:
	}
	if event.Type.Reliability() == Coalescible {
		if !dispatcher.coalescer.add(event) {
			dispatcher.recordPresentationError(ErrPresentationBackpressure)
		}
		return nil
	}
	select {
	case dispatcher.presentationQueue <- event:
	default:
		dispatcher.recordPresentationError(ErrPresentationBackpressure)
	}
	return nil
}

func (dispatcher *Dispatcher) drainPresentation() {
	for {
		select {
		case event := <-dispatcher.presentationQueue:
			dispatcher.deliverPresentation(event)
		default:
			dispatcher.drainCoalesced()
			return
		}
	}
}

func (dispatcher *Dispatcher) drainCoalesced() {
	for {
		event, ok := dispatcher.coalescer.pop()
		if !ok {
			return
		}
		dispatcher.deliverPresentation(event)
	}
}

func (dispatcher *Dispatcher) deliverPresentation(event Envelope) {
	if err := dispatcher.presentationSink.Deliver(dispatcher.ctx, event); err != nil {
		dispatcher.recordPresentationError(err)
	}
}

func (dispatcher *Dispatcher) recordPresentationError(err error) {
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	if dispatcher.presentationErr == nil {
		dispatcher.presentationErr = err
	}
}

func (dispatcher *Dispatcher) reliableFailure() error {
	if err := dispatcher.ReliableError(); err != nil {
		return err
	}
	return core.NewError(core.Cancelled, "event delivery", ErrClosed.Error(), ErrClosed, false)
}

type coalescer struct {
	mu       sync.Mutex
	capacity int
	pending  map[string]Envelope
	order    []string
	signal   chan struct{}
}

func newCoalescer(capacity int) *coalescer {
	return &coalescer{capacity: capacity, pending: make(map[string]Envelope), signal: make(chan struct{}, 1)}
}

func (queue *coalescer) add(event Envelope) bool {
	key := coalesceKey(event)
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if _, exists := queue.pending[key]; !exists {
		if len(queue.pending) >= queue.capacity {
			return false
		}
		queue.order = append(queue.order, key)
	}
	queue.pending[key] = event
	select {
	case queue.signal <- struct{}{}:
	default:
	}
	return true
}

func (queue *coalescer) pop() (Envelope, bool) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if len(queue.order) == 0 {
		return Envelope{}, false
	}
	key := queue.order[0]
	queue.order = queue.order[1:]
	event, exists := queue.pending[key]
	if !exists {
		return Envelope{}, false
	}
	delete(queue.pending, key)
	return event, true
}

func coalesceKey(event Envelope) string {
	key := string(event.SessionID) + "\x00" + string(event.TaskID) + "\x00" + string(event.Type)
	switch {
	case event.Payload.Metric != nil:
		return key + "\x00" + event.Payload.Metric.Key
	case event.Payload.Progress != nil:
		return key + "\x00" + event.Payload.Progress.Stage
	case event.Payload.Heartbeat != nil:
		return key + "\x00" + event.Payload.Heartbeat.Stage
	default:
		return key
	}
}
