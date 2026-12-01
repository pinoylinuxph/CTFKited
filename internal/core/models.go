package core

import "time"

// Mode describes the approved execution mode requested for an operation.
// Policy code, not this package, decides whether a mode is authorized.
type Mode string

const (
	ModeSafe    Mode = "safe"
	ModeActive  Mode = "active"
	ModeSandbox Mode = "sandbox"
)

// IsKnownMode reports whether mode is part of the stable execution-mode
// vocabulary.
func IsKnownMode(mode Mode) bool {
	switch mode {
	case ModeSafe, ModeActive, ModeSandbox:
		return true
	default:
		return false
	}
}

// Status describes a session or task lifecycle state. Transition rules belong
// to the execution engine.
type Status string

const (
	StatusPending   Status = "pending"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusPartial   Status = "partial"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// IsKnownStatus reports whether status is part of the stable V1 lifecycle
// vocabulary.
func IsKnownStatus(status Status) bool {
	switch status {
	case StatusPending, StatusRunning, StatusCompleted, StatusPartial, StatusFailed, StatusCancelled:
		return true
	default:
		return false
	}
}

// Confidence describes the strength of evidence. It is distinct from severity
// and verification status.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// IsKnownConfidence reports whether confidence is part of the stable evidence
// vocabulary.
func IsKnownConfidence(confidence Confidence) bool {
	switch confidence {
	case ConfidenceLow, ConfidenceMedium, ConfidenceHigh:
		return true
	default:
		return false
	}
}

// Severity describes potential impact. The product does not yet define a
// closed severity scale, so callers must not infer an ordering from its value.
type Severity string

// VerificationStatus describes how strongly a record has been verified.
type VerificationStatus string

const (
	VerificationObserved         VerificationStatus = "observed"
	VerificationHeuristic        VerificationStatus = "heuristic"
	VerificationUnverified       VerificationStatus = "unverified"
	VerificationVerifiedLocal    VerificationStatus = "verified-local"
	VerificationOperatorVerified VerificationStatus = "operator-verified"
)

// IsKnownVerificationStatus reports whether status belongs to the stable
// verification vocabulary.
func IsKnownVerificationStatus(status VerificationStatus) bool {
	switch status {
	case VerificationObserved, VerificationHeuristic, VerificationUnverified, VerificationVerifiedLocal, VerificationOperatorVerified:
		return true
	default:
		return false
	}
}

// EvidenceKind identifies the kind of immutable evidence referenced by a
// finding or candidate record.
type EvidenceKind string

const (
	EvidenceArtifact       EvidenceKind = "artifact"
	EvidenceByteRange      EvidenceKind = "byte-range"
	EvidenceHTTPResponse   EvidenceKind = "HTTP-response"
	EvidenceToolLog        EvidenceKind = "tool-log"
	EvidenceTransformation EvidenceKind = "transformation"
	EvidenceDatabaseRecord EvidenceKind = "database-record"
)

// IsKnownEvidenceKind reports whether kind belongs to the stable evidence
// reference vocabulary.
func IsKnownEvidenceKind(kind EvidenceKind) bool {
	switch kind {
	case EvidenceArtifact, EvidenceByteRange, EvidenceHTTPResponse, EvidenceToolLog, EvidenceTransformation, EvidenceDatabaseRecord:
		return true
	default:
		return false
	}
}

// EvidenceRef is bounded metadata that locates immutable evidence without
// embedding artifact bytes, raw logs, credentials, or external-tool output.
type EvidenceRef struct {
	Kind      EvidenceKind `json:"kind"`
	Reference string       `json:"reference"`
	Method    string       `json:"method"`
	Location  string       `json:"location"`
}

// Finding is a standardized observation with typed provenance. Persistence and
// presentation layers decide how it is validated, stored, and rendered.
type Finding struct {
	ID                 FindingID          `json:"id"`
	SessionID          SessionID          `json:"session_id"`
	TaskID             TaskID             `json:"task_id,omitempty"`
	AnalyzerID         AnalyzerID         `json:"analyzer_id"`
	Type               string             `json:"type"`
	Summary            string             `json:"summary"`
	Detail             string             `json:"detail,omitempty"`
	Severity           Severity           `json:"severity,omitempty"`
	SourceArtifactID   ArtifactID         `json:"source_artifact_id,omitempty"`
	SuggestedAction    string             `json:"suggested_action,omitempty"`
	Location           string             `json:"location,omitempty"`
	ToolExecutionID    ToolExecutionID    `json:"tool_execution_id,omitempty"`
	Confidence         Confidence         `json:"confidence"`
	VerificationStatus VerificationStatus `json:"verification_status"`
	Timestamp          time.Time          `json:"timestamp"`
	Evidence           []EvidenceRef      `json:"evidence"`
}

// Artifact is metadata for a session-relative artifact. File creation,
// containment, hashing, and persistence are owned by later units.
type Artifact struct {
	ID                 ArtifactID `json:"id"`
	SessionID          SessionID  `json:"session_id"`
	TaskID             TaskID     `json:"task_id"`
	ParentArtifactID   ArtifactID `json:"parent_artifact_id,omitempty"`
	RelativePath       string     `json:"relative_path"`
	SHA256             string     `json:"sha256"`
	SizeBytes          int64      `json:"size_bytes"`
	MediaType          string     `json:"media_type"`
	Classification     string     `json:"classification"`
	ProducingOperation string     `json:"producing_operation"`
	Relationship       string     `json:"relationship"`
	Timestamp          time.Time  `json:"timestamp"`
}

// Result is a bounded terminal summary. It refers to accepted finding and
// artifact records rather than embedding them. Causes are intentionally kept
// out of default JSON output so technical error details do not leak through a
// generic serializer.
type Result struct {
	Status      Status           `json:"status"`
	Metrics     map[string]int64 `json:"metrics,omitempty"`
	FindingIDs  []FindingID      `json:"finding_ids,omitempty"`
	ArtifactIDs []ArtifactID     `json:"artifact_ids,omitempty"`
	Warnings    []string         `json:"warnings,omitempty"`
	Causes      []*Error         `json:"-"`
}
