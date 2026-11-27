package cli

import (
	"errors"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, 0},
		{"invalid", core.NewError(core.InvalidInput, "", "safe", nil, false), 2},
		{"unsupported", core.NewError(core.UnsupportedInput, "", "safe", nil, false), 2},
		{"dependency", core.NewError(core.MissingDependency, "", "safe", nil, false), 3},
		{"scope", core.NewError(core.ScopeViolation, "", "safe", nil, false), 4},
		{"sandbox", core.NewError(core.SandboxUnavailable, "", "safe", nil, false), 5},
		{"timeout", core.NewError(core.Timeout, "", "safe", nil, true), 124},
		{"cancelled", core.NewError(core.Cancelled, "", "safe", nil, false), 130},
		{"tool execution", core.NewError(core.ToolExecution, "", "safe", nil, false), 1},
		{"parser", core.NewError(core.Parser, "", "safe", nil, false), 1},
		{"database", core.NewError(core.Database, "", "safe", nil, false), 1},
		{"internal", core.NewError(core.Internal, "", "safe", nil, false), 1},
		{"partial", core.NewError(core.PartialAnalysis, "", "safe", nil, false), 1},
		{"unknown", errors.New("raw cause"), 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ExitCode(test.err); got != test.want {
				t.Errorf("ExitCode() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestSafeMessageDoesNotExposeRawCause(t *testing.T) {
	cause := errors.New("credential=secret")
	structured := core.NewError(core.InvalidInput, "parse", "invalid command usage", cause, false)
	if got, want := SafeMessage(structured), "invalid command usage"; got != want {
		t.Errorf("SafeMessage(structured) = %q, want %q", got, want)
	}
	if got, want := SafeMessage(cause), "internal error"; got != want {
		t.Errorf("SafeMessage(raw) = %q, want %q", got, want)
	}
}

func TestNormalizeCommandErrorPreservesStructuredError(t *testing.T) {
	structured := core.NewError(core.ScopeViolation, "scope", "scope rejected", nil, false)
	if got := normalizeCommandError(structured); got != structured {
		t.Error("normalizeCommandError() replaced structured error")
	}
	cause := errors.New("unknown command")
	normalized := normalizeCommandError(cause)
	if got, want := core.KindOf(normalized), core.InvalidInput; got != want {
		t.Errorf("KindOf(normalized) = %q, want %q", got, want)
	}
	if !errors.Is(normalized, cause) {
		t.Error("normalized error does not preserve cause")
	}
}
