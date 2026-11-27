package core

import (
	"errors"
	"testing"
)

func TestIsKnownKindContainsDocumentedVocabulary(t *testing.T) {
	kinds := []Kind{InvalidInput, UnsupportedInput, MissingDependency, ScopeViolation, SandboxUnavailable, Timeout, Cancelled, ToolExecution, Parser, Database, PartialAnalysis, Internal}
	for _, kind := range kinds {
		if !IsKnownKind(kind) {
			t.Errorf("IsKnownKind(%q) = false, want true", kind)
		}
	}
	if IsKnownKind("unknown") {
		t.Error("IsKnownKind(unknown) = true, want false")
	}
}

func TestErrorPreservesCauseWithoutRenderingIt(t *testing.T) {
	cause := errors.New("technical secret-like detail")
	err := NewError(InvalidInput, "parse command", "invalid command usage", cause, false)
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is() = false, want wrapped cause")
	}
	var structured *Error
	if !errors.As(err, &structured) {
		t.Fatal("errors.As() = false, want structured error")
	}
	if got, want := err.Error(), "invalid command usage"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got := err.Error(); got == cause.Error() {
		t.Errorf("Error() = %q, must not expose cause", got)
	}
}

func TestKindOfFallsBackToInternal(t *testing.T) {
	if got := KindOf(errors.New("unstructured")); got != Internal {
		t.Errorf("KindOf(unstructured) = %q, want %q", got, Internal)
	}
	if got := KindOf(NewError("unknown", "operation", "safe", nil, false)); got != Internal {
		t.Errorf("KindOf(unknown) = %q, want %q", got, Internal)
	}
}
