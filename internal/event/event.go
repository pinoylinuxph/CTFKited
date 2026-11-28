// Package event defines the versioned, typed event gateway contract.
package event

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	// SchemaVersion is the V1 serialized event schema.
	SchemaVersion uint16 = 1

	maxMessageBytes = 4096
	maxTextBytes    = 4096
	maxCollection   = 64
)

// Type identifies one versioned event kind.
type Type string

const (
	TypeStarted   Type = "started"
	TypeProgress  Type = "progress"
	TypeMetric    Type = "metric"
	TypeFinding   Type = "finding"
	TypeWarning   Type = "warning"
	TypeError     Type = "error"
	TypeArtifact  Type = "artifact"
	TypeHeartbeat Type = "heartbeat"
	TypeCompleted Type = "completed"
	TypeFailed    Type = "failed"
	TypeCancelled Type = "cancelled"
)

// Reliability describes whether an event may be coalesced.
type Reliability string

const (
	Reliable    Reliability = "reliable"
	Coalescible Reliability = "coalescible"
)

// WarningPayload describes a bounded recoverable warning.
type WarningPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorPayload contains safe structured error fields. Technical causes are
// deliberately excluded from the serialized event.
type ErrorPayload struct {
	Kind      core.Kind `json:"kind"`
	Operation string    `json:"operation,omitempty"`
	Message   string    `json:"message"`
	Retryable bool      `json:"retryable,omitempty"`
}

// ProgressPayload reports bounded stage/count progress. A percentage is not
// represented unless a positive denominator is available.
type ProgressPayload struct {
	Stage         string `json:"stage"`
	Completed     int64  `json:"completed,omitempty"`
	Total         int64  `json:"total,omitempty"`
	ElapsedMillis int64  `json:"elapsed_millis,omitempty"`
}

// MetricPayload reports one bounded named integer metric.
type MetricPayload struct {
	Key   string `json:"key"`
	Value int64  `json:"value"`
	Unit  string `json:"unit,omitempty"`
}

// HeartbeatPayload reports bounded liveness information.
type HeartbeatPayload struct {
	Stage         string `json:"stage,omitempty"`
	ElapsedMillis int64  `json:"elapsed_millis,omitempty"`
}

// ResultSummary is the bounded terminal summary carried by a lifecycle event.
// It references accepted records rather than embedding duplicate records.
type ResultSummary struct {
	Status      core.Status       `json:"status"`
	Metrics     map[string]int64  `json:"metrics,omitempty"`
	FindingIDs  []core.FindingID  `json:"finding_ids,omitempty"`
	ArtifactIDs []core.ArtifactID `json:"artifact_ids,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// LifecyclePayload carries engine-owned lifecycle state and optional safe
// result/error summaries.
type LifecyclePayload struct {
	Status core.Status    `json:"status"`
	Result *ResultSummary `json:"result,omitempty"`
	Error  *ErrorPayload  `json:"error,omitempty"`
}

// Payload is a closed typed union. Exactly one member is populated and it
// must match the envelope's event type.
type Payload struct {
	Lifecycle *LifecyclePayload `json:"lifecycle,omitempty"`
	Progress  *ProgressPayload  `json:"progress,omitempty"`
	Metric    *MetricPayload    `json:"metric,omitempty"`
	Finding   *core.Finding     `json:"finding,omitempty"`
	Warning   *WarningPayload   `json:"warning,omitempty"`
	Error     *ErrorPayload     `json:"error,omitempty"`
	Artifact  *core.Artifact    `json:"artifact,omitempty"`
	Heartbeat *HeartbeatPayload `json:"heartbeat,omitempty"`
}

// Envelope is the versioned event representation exchanged with later sinks.
type Envelope struct {
	SchemaVersion uint16          `json:"schema_version"`
	Sequence      uint64          `json:"sequence"`
	Type          Type            `json:"type"`
	Timestamp     time.Time       `json:"timestamp"`
	SessionID     core.SessionID  `json:"session_id"`
	TaskID        core.TaskID     `json:"task_id"`
	AnalyzerID    core.AnalyzerID `json:"analyzer_id"`
	Message       string          `json:"message,omitempty"`
	Payload       Payload         `json:"payload"`
}

// Reliability returns the fixed delivery class for an event type.
func (eventType Type) Reliability() Reliability {
	switch eventType {
	case TypeProgress, TypeMetric, TypeHeartbeat:
		return Coalescible
	case TypeStarted, TypeFinding, TypeWarning, TypeError, TypeArtifact, TypeCompleted, TypeFailed, TypeCancelled:
		return Reliable
	default:
		return ""
	}
}

// IsKnown reports whether eventType belongs to the V1 vocabulary.
func (eventType Type) IsKnown() bool {
	return eventType.Reliability() != ""
}

// Clone returns a defensive copy of the complete envelope.
func (event Envelope) Clone() Envelope {
	event.Payload = event.Payload.Clone()
	return event
}

// Clone returns a defensive copy of the typed payload.
func (payload Payload) Clone() Payload {
	clone := payload
	if payload.Lifecycle != nil {
		lifecycle := *payload.Lifecycle
		if payload.Lifecycle.Result != nil {
			result := cloneResult(*payload.Lifecycle.Result)
			lifecycle.Result = &result
		}
		if payload.Lifecycle.Error != nil {
			errorPayload := *payload.Lifecycle.Error
			lifecycle.Error = &errorPayload
		}
		clone.Lifecycle = &lifecycle
	}
	if payload.Progress != nil {
		progress := *payload.Progress
		clone.Progress = &progress
	}
	if payload.Metric != nil {
		metric := *payload.Metric
		clone.Metric = &metric
	}
	if payload.Finding != nil {
		finding := *payload.Finding
		finding.Evidence = append([]core.EvidenceRef(nil), payload.Finding.Evidence...)
		clone.Finding = &finding
	}
	if payload.Warning != nil {
		warning := *payload.Warning
		clone.Warning = &warning
	}
	if payload.Error != nil {
		errorPayload := *payload.Error
		clone.Error = &errorPayload
	}
	if payload.Artifact != nil {
		artifact := *payload.Artifact
		clone.Artifact = &artifact
	}
	if payload.Heartbeat != nil {
		heartbeat := *payload.Heartbeat
		clone.Heartbeat = &heartbeat
	}
	return clone
}

// Validate checks schema, identity, bounds, type/payload compatibility, and
// lifecycle rules without performing side effects.
func (event Envelope) Validate() error {
	if event.SchemaVersion != SchemaVersion {
		return invalid("event validation", "unsupported event schema version")
	}
	if event.Sequence == 0 {
		return invalid("event validation", "event sequence must be positive")
	}
	if event.Timestamp.IsZero() || event.Timestamp.Location() != time.UTC || event.Timestamp.Nanosecond() == 0 {
		return invalid("event validation", "event timestamp must be a nonzero UTC time with subsecond precision")
	}
	if event.SessionID.IsZero() || event.TaskID.IsZero() || event.AnalyzerID.IsZero() {
		return invalid("event validation", "event session, task, and analyzer IDs are required")
	}
	if !event.Type.IsKnown() {
		return invalid("event validation", "unknown event type")
	}
	if err := validateText(event.Message, maxMessageBytes, "event message", false); err != nil {
		return err
	}
	if err := event.validatePayload(); err != nil {
		return err
	}
	encoded, err := json.Marshal(event.Payload)
	if err != nil {
		return invalid("event validation", "event payload is not serializable")
	}
	if len(encoded) > maxTextBytes {
		return invalid("event validation", "event payload exceeds the size limit")
	}
	return nil
}

func (event Envelope) validatePayload() error {
	payloadCount := 0
	if event.Payload.Lifecycle != nil {
		payloadCount++
	}
	if event.Payload.Progress != nil {
		payloadCount++
	}
	if event.Payload.Metric != nil {
		payloadCount++
	}
	if event.Payload.Finding != nil {
		payloadCount++
	}
	if event.Payload.Warning != nil {
		payloadCount++
	}
	if event.Payload.Error != nil {
		payloadCount++
	}
	if event.Payload.Artifact != nil {
		payloadCount++
	}
	if event.Payload.Heartbeat != nil {
		payloadCount++
	}
	if payloadCount != 1 {
		return invalid("event validation", "event must contain exactly one typed payload")
	}
	switch event.Type {
	case TypeStarted, TypeCompleted, TypeFailed, TypeCancelled:
		if event.Payload.Lifecycle == nil {
			return invalid("event validation", "lifecycle event requires a lifecycle payload")
		}
		return validateLifecycle(event.Type, *event.Payload.Lifecycle)
	case TypeProgress:
		if event.Payload.Progress == nil {
			return invalid("event validation", "progress event requires a progress payload")
		}
		return validateProgress(*event.Payload.Progress)
	case TypeMetric:
		if event.Payload.Metric == nil {
			return invalid("event validation", "metric event requires a metric payload")
		}
		return validateMetric(*event.Payload.Metric)
	case TypeFinding:
		if event.Payload.Finding == nil {
			return invalid("event validation", "finding event requires a finding payload")
		}
		return validateFinding(event, *event.Payload.Finding)
	case TypeWarning:
		if event.Payload.Warning == nil {
			return invalid("event validation", "warning event requires a warning payload")
		}
		return validateWarning(*event.Payload.Warning)
	case TypeError:
		if event.Payload.Error == nil {
			return invalid("event validation", "error event requires an error payload")
		}
		return validateError(*event.Payload.Error)
	case TypeArtifact:
		if event.Payload.Artifact == nil {
			return invalid("event validation", "artifact event requires an artifact payload")
		}
		return validateArtifact(event, *event.Payload.Artifact)
	case TypeHeartbeat:
		if event.Payload.Heartbeat == nil {
			return invalid("event validation", "heartbeat event requires a heartbeat payload")
		}
		return validateHeartbeat(*event.Payload.Heartbeat)
	default:
		return invalid("event validation", "unknown event type")
	}
}

func validateLifecycle(eventType Type, lifecycle LifecyclePayload) error {
	if !core.IsKnownStatus(lifecycle.Status) {
		return invalid("event validation", "lifecycle status is unknown")
	}
	switch eventType {
	case TypeStarted:
		if lifecycle.Status != core.StatusRunning || lifecycle.Result != nil || lifecycle.Error != nil {
			return invalid("event validation", "started event must carry running status only")
		}
	case TypeCompleted:
		if lifecycle.Status != core.StatusCompleted && lifecycle.Status != core.StatusPartial {
			return invalid("event validation", "completed event must carry completed or partial status")
		}
	case TypeFailed:
		if lifecycle.Status != core.StatusFailed || lifecycle.Error == nil {
			return invalid("event validation", "failed event must carry failed status and an error")
		}
	case TypeCancelled:
		if lifecycle.Status != core.StatusCancelled {
			return invalid("event validation", "cancelled event must carry cancelled status")
		}
	}
	if lifecycle.Result != nil {
		if err := validateResult(*lifecycle.Result); err != nil {
			return err
		}
	}
	if lifecycle.Error != nil {
		if err := validateError(*lifecycle.Error); err != nil {
			return err
		}
	}
	return nil
}

func validateResult(result ResultSummary) error {
	if !core.IsKnownStatus(result.Status) {
		return invalid("event validation", "result status is unknown")
	}
	if len(result.Metrics) > maxCollection || len(result.FindingIDs) > maxCollection || len(result.ArtifactIDs) > maxCollection || len(result.Warnings) > maxCollection {
		return invalid("event validation", "result summary exceeds collection limits")
	}
	for key, value := range result.Metrics {
		if err := validateText(key, maxTextBytes, "metric key", true); err != nil {
			return err
		}
		if value == math.MinInt64 {
			return invalid("event validation", "metric value is out of bounds")
		}
	}
	for _, warning := range result.Warnings {
		if err := validateText(warning, maxTextBytes, "result warning", true); err != nil {
			return err
		}
	}
	return nil
}

func validateProgress(progress ProgressPayload) error {
	if err := validateText(progress.Stage, maxTextBytes, "progress stage", false); err != nil {
		return err
	}
	if progress.Completed < 0 || progress.Total < 0 || progress.ElapsedMillis < 0 || progress.Completed > progress.Total && progress.Total > 0 {
		return invalid("event validation", "progress values are out of bounds")
	}
	return nil
}

func validateMetric(metric MetricPayload) error {
	if err := validateText(metric.Key, maxTextBytes, "metric key", false); err != nil {
		return err
	}
	return validateText(metric.Unit, maxTextBytes, "metric unit", true)
}

func validateWarning(warning WarningPayload) error {
	if err := validateText(warning.Code, maxTextBytes, "warning code", false); err != nil {
		return err
	}
	return validateText(warning.Message, maxTextBytes, "warning message", false)
}

func validateError(errorPayload ErrorPayload) error {
	if !core.IsKnownKind(errorPayload.Kind) {
		return invalid("event validation", "error kind is unknown")
	}
	if err := validateText(errorPayload.Operation, maxTextBytes, "error operation", true); err != nil {
		return err
	}
	return validateText(errorPayload.Message, maxTextBytes, "error message", false)
}

func validateHeartbeat(heartbeat HeartbeatPayload) error {
	if err := validateText(heartbeat.Stage, maxTextBytes, "heartbeat stage", true); err != nil {
		return err
	}
	if heartbeat.ElapsedMillis < 0 {
		return invalid("event validation", "heartbeat elapsed time cannot be negative")
	}
	return nil
}

func validateFinding(event Envelope, finding core.Finding) error {
	if finding.ID.IsZero() || finding.SessionID != event.SessionID || finding.AnalyzerID != event.AnalyzerID {
		return invalid("event validation", "finding identity does not match the envelope")
	}
	if len(finding.Evidence) > maxCollection {
		return invalid("event validation", "finding evidence exceeds the collection limit")
	}
	return nil
}

func validateArtifact(event Envelope, artifact core.Artifact) error {
	if artifact.ID.IsZero() || artifact.SessionID != event.SessionID || artifact.TaskID != event.TaskID {
		return invalid("event validation", "artifact identity does not match the envelope")
	}
	return nil
}

func validateText(value string, limit int, label string, optional bool) error {
	if optional && value == "" {
		return nil
	}
	if value == "" || len(value) > limit || !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return invalid("event validation", fmt.Sprintf("%s is empty, invalid, or too large", label))
	}
	return nil
}

func cloneResult(result ResultSummary) ResultSummary {
	result.Metrics = copyMetrics(result.Metrics)
	result.FindingIDs = append([]core.FindingID(nil), result.FindingIDs...)
	result.ArtifactIDs = append([]core.ArtifactID(nil), result.ArtifactIDs...)
	result.Warnings = append([]string(nil), result.Warnings...)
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

func invalid(operation, message string) error {
	return core.NewError(core.InvalidInput, operation, message, nil, false)
}
