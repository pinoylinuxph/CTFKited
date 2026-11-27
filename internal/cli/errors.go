package cli

import "github.com/pinoylinuxph/ctfkited/internal/core"

// ExitCode maps a structured error to the documented process exit code.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	switch core.KindOf(err) {
	case core.InvalidInput, core.UnsupportedInput:
		return 2
	case core.MissingDependency:
		return 3
	case core.ScopeViolation:
		return 4
	case core.SandboxUnavailable:
		return 5
	case core.Timeout:
		return 124
	case core.Cancelled:
		return 130
	default:
		return 1
	}
}

// SafeMessage returns a message suitable for normal stderr presentation.
func SafeMessage(err error) string {
	if err == nil {
		return ""
	}
	structured, ok := core.AsError(err)
	if !ok || !core.IsKnownKind(structured.Kind) || structured.Message == "" {
		return "internal error"
	}
	return structured.Message
}

func normalizeCommandError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := core.AsError(err); ok {
		return err
	}
	return core.NewError(core.InvalidInput, "parse command", "invalid command usage", err, false)
}
