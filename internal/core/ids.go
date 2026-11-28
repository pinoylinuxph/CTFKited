package core

// SessionID identifies one analysis session. Its format is opaque to core.
type SessionID string

// IsZero reports whether id has no value.
func (id SessionID) IsZero() bool {
	return id == ""
}

// TaskID identifies one task within an analysis session. Its format is opaque
// to core.
type TaskID string

// IsZero reports whether id has no value.
func (id TaskID) IsZero() bool {
	return id == ""
}

// AnalyzerID identifies an analyzer. Its format is opaque to core.
type AnalyzerID string

// IsZero reports whether id has no value.
func (id AnalyzerID) IsZero() bool {
	return id == ""
}

// FindingID identifies one accepted finding. Its format is opaque to core.
type FindingID string

// IsZero reports whether id has no value.
func (id FindingID) IsZero() bool {
	return id == ""
}

// ArtifactID identifies one accepted artifact. Its format is opaque to core.
type ArtifactID string

// IsZero reports whether id has no value.
func (id ArtifactID) IsZero() bool {
	return id == ""
}

// ToolExecutionID identifies one controlled tool execution. Its format is
// opaque to core.
type ToolExecutionID string

// IsZero reports whether id has no value.
func (id ToolExecutionID) IsZero() bool {
	return id == ""
}
