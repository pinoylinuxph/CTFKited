// Package core contains stable application-domain contracts.
package core

import "errors"

// Kind classifies failures independently of CLI presentation.
type Kind string

const (
	InvalidInput       Kind = "invalid_input"
	UnsupportedInput   Kind = "unsupported_input"
	MissingDependency  Kind = "missing_dependency"
	ScopeViolation     Kind = "scope_violation"
	SandboxUnavailable Kind = "sandbox_unavailable"
	Timeout            Kind = "timeout"
	Cancelled          Kind = "cancelled"
	ToolExecution      Kind = "tool_execution"
	Parser             Kind = "parser"
	Database           Kind = "database"
	PartialAnalysis    Kind = "partial_analysis"
	Internal           Kind = "internal"
)

// Error carries a stable kind and safe user message while retaining a cause
// for programmatic diagnostics through errors.Is and errors.As.
type Error struct {
	Kind      Kind
	Operation string
	Message   string
	Cause     error
	Retryable bool
}

// NewError constructs a structured application error.
func NewError(kind Kind, operation, message string, cause error, retryable bool) *Error {
	return &Error{Kind: kind, Operation: operation, Message: message, Cause: cause, Retryable: retryable}
}

// Error returns only the safe message. It never returns the wrapped cause.
func (err *Error) Error() string {
	if err == nil {
		return ""
	}
	if err.Message != "" {
		return err.Message
	}
	return "operation failed"
}

// Unwrap exposes the technical cause to programmatic callers.
func (err *Error) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.Cause
}

// AsError returns the first structured error in an error chain.
func AsError(err error) (*Error, bool) {
	var structured *Error
	if !errors.As(err, &structured) {
		return nil, false
	}
	return structured, true
}

// KindOf returns a documented kind or Internal for unstructured/unknown errors.
func KindOf(err error) Kind {
	structured, ok := AsError(err)
	if !ok || !IsKnownKind(structured.Kind) {
		return Internal
	}
	return structured.Kind
}

// IsKnownKind reports whether kind belongs to the stable vocabulary.
func IsKnownKind(kind Kind) bool {
	switch kind {
	case InvalidInput, UnsupportedInput, MissingDependency, ScopeViolation,
		SandboxUnavailable, Timeout, Cancelled, ToolExecution, Parser,
		Database, PartialAnalysis, Internal:
		return true
	default:
		return false
	}
}
