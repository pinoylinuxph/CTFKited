package core

import (
	"encoding/json"
	"testing"
)

func TestIdentifiersAreOpaqueStringsWithSafeZeroValues(t *testing.T) {
	tests := []struct {
		name    string
		zero    bool
		nonZero bool
	}{
		{"session", SessionID("").IsZero(), SessionID("session-1").IsZero()},
		{"task", TaskID("").IsZero(), TaskID("task-1").IsZero()},
		{"analyzer", AnalyzerID("").IsZero(), AnalyzerID("analyzer-1").IsZero()},
		{"finding", FindingID("").IsZero(), FindingID("finding-1").IsZero()},
		{"artifact", ArtifactID("").IsZero(), ArtifactID("artifact-1").IsZero()},
		{"tool execution", ToolExecutionID("").IsZero(), ToolExecutionID("tool-1").IsZero()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if !test.zero {
				t.Error("zero identifier IsZero() = false, want true")
			}
			if test.nonZero {
				t.Error("non-zero identifier IsZero() = true, want false")
			}
		})
	}
}

func TestIdentifierJSONUsesStringValues(t *testing.T) {
	encoded, err := json.Marshal(struct {
		Session SessionID `json:"session_id"`
		Task    TaskID    `json:"task_id"`
	}{
		Session: "session-1",
		Task:    "task-1",
	})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	if got, want := string(encoded), `{"session_id":"session-1","task_id":"task-1"}`; got != want {
		t.Errorf("json.Marshal() = %s, want %s", got, want)
	}
}
