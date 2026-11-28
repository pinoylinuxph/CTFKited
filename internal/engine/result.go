// Package engine owns analysis-operation lifecycle and terminal-result policy.
package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

const (
	maxResultItems   = 64
	maxResultText    = 4096
	maxResultIDBytes = 256
)

// EvidenceReferenceValidator verifies that result references identify records
// already accepted for the current session and task. It is read-only; storage
// ownership remains outside the engine.
type EvidenceReferenceValidator interface {
	ValidateReferences(context.Context, core.SessionID, core.TaskID, []core.FindingID, []core.ArtifactID) error
}

// Outcome is the bounded terminal state produced by one engine run.
type Outcome struct {
	Result            core.Result
	Status            core.Status
	PrimaryError      error
	TerminalEvent     event.Type
	StartedPublished  bool
	TerminalPublished bool
	TerminalError     error
}

func validateResultAndError(ctx context.Context, sessionID core.SessionID, taskID core.TaskID, result core.Result, operationErr error, references EvidenceReferenceValidator) (core.Result, error) {
	if ctx == nil {
		return core.Result{}, invalid("result validation", "validation context is required")
	}
	if sessionID.IsZero() || taskID.IsZero() {
		return core.Result{}, invalid("result validation", "session and task IDs are required")
	}

	result = cloneResult(result)
	if operationErr != nil && result.Status == "" {
		result.Status = statusForError(operationErr)
	}
	if !core.IsKnownStatus(result.Status) {
		return core.Result{}, invalid("result validation", "result status is unknown or missing")
	}
	if result.Status == core.StatusPending || result.Status == core.StatusRunning {
		return core.Result{}, invalid("result validation", "result status is not terminal")
	}
	if err := validateResultShape(result); err != nil {
		return core.Result{}, err
	}
	if err := validateReferences(ctx, sessionID, taskID, result, references); err != nil {
		return core.Result{}, err
	}

	if operationErr == nil {
		switch result.Status {
		case core.StatusCompleted:
			if len(result.Causes) > 0 {
				return core.Result{}, invalid("result validation", "completed result cannot carry structured causes")
			}
			return result, nil
		case core.StatusPartial:
			if len(result.Causes) == 0 {
				return core.Result{}, invalid("result validation", "partial result requires a structured cause")
			}
			if len(result.FindingIDs) == 0 && len(result.ArtifactIDs) == 0 {
				return core.Result{}, invalid("result validation", "partial result requires accepted evidence")
			}
			return result, result.Causes[0]
		default:
			return core.Result{}, invalid("result validation", "failed or cancelled result requires a structured error")
		}
	}

	structured := normalizeError(operationErr, core.Internal, "analysis operation", "analysis operation failed")
	switch result.Status {
	case core.StatusCompleted:
		return core.Result{}, invalid("result validation", "successful result cannot contain a primary error")
	case core.StatusPartial:
		if core.KindOf(structured) != core.PartialAnalysis {
			return core.Result{}, invalid("result validation", "partial result requires a partial-analysis error")
		}
		if len(result.Causes) == 0 {
			result.Causes = []*core.Error{structured}
		}
		if len(result.FindingIDs) == 0 && len(result.ArtifactIDs) == 0 {
			return core.Result{}, invalid("result validation", "partial result requires accepted evidence")
		}
		return result, structured
	case core.StatusFailed:
		if core.KindOf(structured) == core.Cancelled {
			return core.Result{}, invalid("result validation", "failed result cannot carry cancellation")
		}
		return result, structured
	case core.StatusCancelled:
		if core.KindOf(structured) != core.Cancelled && !errors.Is(structured, context.Canceled) {
			return core.Result{}, invalid("result validation", "cancelled result requires a cancellation error")
		}
		return result, structured
	default:
		return core.Result{}, invalid("result validation", "result status is not terminal")
	}
}

func validateResultShape(result core.Result) error {
	if len(result.Metrics) > maxResultItems || len(result.FindingIDs) > maxResultItems || len(result.ArtifactIDs) > maxResultItems || len(result.Warnings) > maxResultItems || len(result.Causes) > maxResultItems {
		return invalid("result validation", "result collections exceed their limits")
	}
	for key, value := range result.Metrics {
		if err := validateText(key, "metric key", true); err != nil {
			return err
		}
		if value == math.MinInt64 {
			return invalid("result validation", "metric value is out of bounds")
		}
	}
	if err := validateUniqueIDs("finding", result.FindingIDs, func(id core.FindingID) bool { return id.IsZero() }, func(id core.FindingID) string { return string(id) }); err != nil {
		return err
	}
	if err := validateUniqueIDs("artifact", result.ArtifactIDs, func(id core.ArtifactID) bool { return id.IsZero() }, func(id core.ArtifactID) string { return string(id) }); err != nil {
		return err
	}
	for _, warning := range result.Warnings {
		if err := validateText(warning, "result warning", false); err != nil {
			return err
		}
	}
	for _, cause := range result.Causes {
		if cause == nil || !core.IsKnownKind(cause.Kind) || cause.Message == "" {
			return invalid("result validation", "structured result causes must be known and descriptive")
		}
		if err := validateText(cause.Operation, "result cause operation", true); err != nil {
			return err
		}
		if err := validateText(cause.Message, "result cause message", false); err != nil {
			return err
		}
	}
	return nil
}

func validateReferences(ctx context.Context, sessionID core.SessionID, taskID core.TaskID, result core.Result, references EvidenceReferenceValidator) error {
	if len(result.FindingIDs) == 0 && len(result.ArtifactIDs) == 0 {
		return nil
	}
	if references == nil {
		return invalid("result validation", "accepted-evidence validator is required for result references")
	}
	if err := references.ValidateReferences(ctx, sessionID, taskID, append([]core.FindingID(nil), result.FindingIDs...), append([]core.ArtifactID(nil), result.ArtifactIDs...)); err != nil {
		if _, ok := core.AsError(err); ok {
			return err
		}
		return core.NewError(core.Internal, "result validation", "accepted-evidence validation failed", err, false)
	}
	return nil
}

func validateUniqueIDs[T comparable](label string, values []T, zero func(T) bool, text func(T) string) error {
	seen := make(map[T]struct{}, len(values))
	for _, value := range values {
		if zero(value) {
			return invalid("result validation", fmt.Sprintf("%s ID is required", label))
		}
		valueText := text(value)
		if len(valueText) > maxResultIDBytes || !utf8.ValidString(valueText) || strings.IndexByte(valueText, 0) >= 0 {
			return invalid("result validation", fmt.Sprintf("%s ID is invalid or too large", label))
		}
		if _, exists := seen[value]; exists {
			return invalid("result validation", fmt.Sprintf("duplicate %s ID", label))
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validateText(value, label string, optional bool) error {
	if optional && value == "" {
		return nil
	}
	if value == "" || len(value) > maxResultText || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return invalid("result validation", fmt.Sprintf("%s is empty, invalid, or too large", label))
	}
	return nil
}

func cloneResult(result core.Result) core.Result {
	result.Metrics = copyMetrics(result.Metrics)
	result.FindingIDs = append([]core.FindingID(nil), result.FindingIDs...)
	result.ArtifactIDs = append([]core.ArtifactID(nil), result.ArtifactIDs...)
	result.Warnings = append([]string(nil), result.Warnings...)
	if result.Causes != nil {
		causes := result.Causes
		result.Causes = make([]*core.Error, len(causes))
		for index, cause := range causes {
			if cause == nil {
				continue
			}
			copyOfCause := *cause
			result.Causes[index] = &copyOfCause
		}
	}
	return result
}

func copyMetrics(metrics map[string]int64) map[string]int64 {
	if metrics == nil {
		return nil
	}
	copyOfMetrics := make(map[string]int64, len(metrics))
	for key, value := range metrics {
		copyOfMetrics[key] = value
	}
	return copyOfMetrics
}

func statusForError(err error) core.Status {
	if errors.Is(err, context.Canceled) || core.KindOf(err) == core.Cancelled {
		return core.StatusCancelled
	}
	return core.StatusFailed
}

func normalizeError(err error, fallbackKind core.Kind, operation, message string) *core.Error {
	if err == nil {
		return nil
	}
	if structured, ok := core.AsError(err); ok && core.IsKnownKind(structured.Kind) {
		return structured
	}
	if errors.Is(err, context.Canceled) {
		return core.NewError(core.Cancelled, operation, "analysis was cancelled", err, false)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return core.NewError(core.Timeout, operation, "analysis deadline exceeded", err, false)
	}
	return core.NewError(fallbackKind, operation, message, err, false)
}

func invalid(operation, message string) error {
	return core.NewError(core.InvalidInput, operation, message, nil, false)
}
