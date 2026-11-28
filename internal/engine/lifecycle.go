package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

// Operation is one bounded analyzer or workflow operation. It must honor ctx
// and return only bounded core.Result metadata.
type Operation func(context.Context) (core.Result, error)

// Publisher is the narrow event gateway consumed by the engine. The accepted
// event.Dispatcher satisfies this interface.
type Publisher interface {
	Publish(context.Context, event.Envelope) error
}

// Config defines one engine-owned task lifecycle.
type Config struct {
	SessionID  core.SessionID
	TaskID     core.TaskID
	AnalyzerID core.AnalyzerID
	Timeout    time.Duration

	Publisher  Publisher
	Sequencer  *event.Sequencer
	References EvidenceReferenceValidator
	Clock      func() time.Time
}

// Engine runs one operation at a time for a fixed session/task identity.
type Engine struct {
	config  Config
	mu      sync.Mutex
	started bool
}

// New constructs a lifecycle engine with explicit event and evidence owners.
func New(config Config) (*Engine, error) {
	if config.SessionID.IsZero() || config.TaskID.IsZero() || config.AnalyzerID.IsZero() {
		return nil, invalid("engine", "session, task, and analyzer IDs are required")
	}
	if config.Timeout < 0 {
		return nil, invalid("engine", "timeout cannot be negative")
	}
	if config.Publisher == nil {
		return nil, invalid("engine", "event publisher is required")
	}
	if config.References == nil {
		return nil, invalid("engine", "accepted-evidence validator is required")
	}
	if config.Sequencer == nil {
		config.Sequencer = event.NewSequencer()
	}
	if config.Clock == nil {
		config.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{config: config}, nil
}

// Run executes operation under the caller's context and emits one start and
// one terminal lifecycle event. The returned error is the terminal delivery
// error when publication fails; otherwise it is the operation/result error.
func (engine *Engine) Run(ctx context.Context, operation Operation) (Outcome, error) {
	if engine == nil {
		return Outcome{}, core.NewError(core.Internal, "engine", "engine is nil", nil, false)
	}
	if ctx == nil {
		return Outcome{}, invalid("engine", "run context is required")
	}
	if operation == nil {
		return Outcome{}, invalid("engine", "operation is required")
	}
	engine.mu.Lock()
	if engine.started {
		engine.mu.Unlock()
		return Outcome{}, core.NewError(core.InvalidInput, "engine", "engine run has already started", nil, false)
	}
	engine.started = true
	engine.mu.Unlock()

	var runCtx context.Context
	var cancel context.CancelFunc
	if engine.config.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, engine.config.Timeout)
	} else {
		runCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	outcome := Outcome{}
	startErr := engine.publishLifecycle(runCtx, event.TypeStarted, core.StatusRunning, core.Result{}, nil)
	if startErr == nil {
		outcome.StartedPublished = true
	}

	var result core.Result
	var operationErr error
	if startErr == nil {
		result, operationErr = operation(runCtx)
		if operationErr == nil && runCtx.Err() != nil {
			operationErr = runCtx.Err()
			result.Status = statusForError(operationErr)
		} else if operationErr != nil && (errors.Is(operationErr, context.Canceled) || errors.Is(operationErr, context.DeadlineExceeded) || core.KindOf(operationErr) == core.Cancelled || core.KindOf(operationErr) == core.Timeout) {
			result.Status = statusForError(operationErr)
		}
	} else {
		operationErr = normalizeError(startErr, core.Internal, "start lifecycle", "analysis could not start")
		result.Status = statusForError(operationErr)
	}

	validated, validationErr := validateResultAndError(runCtx, engine.config.SessionID, engine.config.TaskID, result, operationErr, engine.config.References)
	if validationErr != nil && validated.Status == "" {
		validated = core.Result{Status: core.StatusFailed}
		operationErr = core.NewError(core.Internal, "result validation", "analysis result was invalid", validationErr, false)
	} else {
		result = validated
		if validationErr != nil {
			operationErr = validationErr
		}
	}
	if validated.Status != "" {
		result = validated
	}
	if result.Status == "" {
		result.Status = core.StatusFailed
	}

	outcome.Result = cloneResult(result)
	outcome.Status = result.Status
	outcome.PrimaryError = operationErr
	outcome.TerminalEvent = terminalType(result.Status)

	terminalErr := engine.publishLifecycle(runCtx, outcome.TerminalEvent, result.Status, result, operationErr)
	if terminalErr != nil {
		outcome.TerminalError = terminalErr
		outcome.TerminalPublished = false
		if result.Status == core.StatusCompleted || result.Status == core.StatusPartial {
			outcome.Result.Status = core.StatusFailed
			outcome.Status = core.StatusFailed
			outcome.TerminalEvent = event.TypeFailed
		}
		return outcome, terminalErr
	}
	outcome.TerminalPublished = true
	return outcome, operationErr
}

func (engine *Engine) publishLifecycle(ctx context.Context, eventType event.Type, status core.Status, result core.Result, operationErr error) error {
	sequence, err := engine.config.Sequencer.Next(engine.config.SessionID)
	if err != nil {
		return err
	}
	lifecycle := &event.LifecyclePayload{Status: status}
	if eventType != event.TypeStarted {
		summary := resultSummary(result)
		lifecycle.Result = &summary
		if operationErr != nil {
			structured := normalizeError(operationErr, core.Internal, "analysis lifecycle", "analysis operation failed")
			lifecycle.Error = &event.ErrorPayload{Kind: structured.Kind, Operation: structured.Operation, Message: structured.Message, Retryable: structured.Retryable}
		}
	}
	lifecycleEvent := event.Envelope{
		SchemaVersion: event.SchemaVersion,
		Sequence:      sequence,
		Type:          eventType,
		Timestamp:     engine.config.Clock().UTC(),
		SessionID:     engine.config.SessionID,
		TaskID:        engine.config.TaskID,
		AnalyzerID:    engine.config.AnalyzerID,
		Message:       lifecycleMessage(eventType, status),
		Payload:       event.Payload{Lifecycle: lifecycle},
	}
	return engine.config.Publisher.Publish(ctx, lifecycleEvent)
}

func lifecycleMessage(eventType event.Type, status core.Status) string {
	switch eventType {
	case event.TypeStarted:
		return "analysis started"
	case event.TypeCompleted:
		if status == core.StatusPartial {
			return "analysis completed with partial results"
		}
		return "analysis completed"
	case event.TypeCancelled:
		return "analysis cancelled"
	case event.TypeFailed:
		return "analysis failed"
	default:
		return "analysis lifecycle updated"
	}
}

func resultSummary(result core.Result) event.ResultSummary {
	return event.ResultSummary{
		Status:      result.Status,
		Metrics:     copyMetrics(result.Metrics),
		FindingIDs:  append([]core.FindingID(nil), result.FindingIDs...),
		ArtifactIDs: append([]core.ArtifactID(nil), result.ArtifactIDs...),
		Warnings:    append([]string(nil), result.Warnings...),
	}
}

func terminalType(status core.Status) event.Type {
	switch status {
	case core.StatusCompleted, core.StatusPartial:
		return event.TypeCompleted
	case core.StatusCancelled:
		return event.TypeCancelled
	default:
		return event.TypeFailed
	}
}

// IsCancellation reports whether an outcome was cancelled by its context or
// structured cancellation cause.
func (outcome Outcome) IsCancellation() bool {
	return outcome.Status == core.StatusCancelled || errors.Is(outcome.PrimaryError, context.Canceled)
}
