// Package execution contains the controlled local process boundary.
package execution

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	defaultTerminationGrace = time.Second
	maxTerminationGrace     = 5 * time.Second
	maxProcessTimeout       = time.Hour
	maxOutputBytes          = 64 * 1024 * 1024
	maxArgumentCount        = 128
	maxArgumentBytes        = 4 * 1024
	maxArgumentTotalBytes   = 16 * 1024
	maxResultArgumentBytes  = 64 * 1024
)

const truncatedArgument = "[TRUNCATED]"

// Limits controls one bounded child execution.
type Limits struct {
	Timeout          time.Duration
	MaxOutputBytes   int64
	TerminationGrace time.Duration
}

// DefaultLimits returns conservative process limits. Callers may provide
// tighter effective values, but must not exceed the hard ceilings validated by
// the executor.
func DefaultLimits() Limits {
	return Limits{
		Timeout:          120 * time.Second,
		MaxOutputBytes:   4 * 1024 * 1024,
		TerminationGrace: defaultTerminationGrace,
	}
}

// Request describes one already-approved local tool invocation. Executable is
// a resolved path supplied by an adapter inventory; it is not a tool name.
type Request struct {
	Executable string
	Args       []string
	Env        []string
	Dir        string
	LogDir     string
	Limits     Limits
}

// Result contains bounded process and log metadata. It never embeds raw
// stdout/stderr; those remain in the private log files.
type Result struct {
	Executable      string
	Args            []string
	PID             int
	ExitCode        int
	Signal          string
	StartedAt       time.Time
	FinishedAt      time.Time
	Duration        time.Duration
	StdoutLogPath   string
	StderrLogPath   string
	StdoutBytes     int64
	StderrBytes     int64
	StdoutTruncated bool
	StderrTruncated bool
	OutputLimitHit  bool
	TimedOut        bool
	Cancelled       bool
}

// Executor owns no mutable global state and is safe to construct per
// application or per execution engine.
type Executor struct{}

// NewExecutor constructs a controlled process executor.
func NewExecutor() *Executor {
	return &Executor{}
}

// Run starts one direct-argv process and returns its bounded execution
// metadata. A non-nil Result may accompany a structured error when the child
// started but timed out, was cancelled, exceeded output, or exited nonzero.
func (executor *Executor) Run(ctx context.Context, request Request) (Result, error) {
	if executor == nil {
		return Result{}, core.NewError(core.Internal, "process execution", "process executor is nil", nil, false)
	}
	if ctx == nil {
		return Result{}, invalid("process execution", "execution context is required")
	}
	normalized, err := validateRequest(request)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, mapContextError(err)
	}

	stdoutFile, stdoutName, stderrFile, stderrName, err := createLogFiles(normalized.LogDir)
	if err != nil {
		return Result{}, core.NewError(core.ToolExecution, "process logs", "unable to create process logs", err, false)
	}
	cleanupLogs := true
	defer func() {
		if cleanupLogs {
			_ = stdoutFile.Close()
			_ = stderrFile.Close()
			_ = os.Remove(filepath.Join(normalized.LogDir, stdoutName))
			_ = os.Remove(filepath.Join(normalized.LogDir, stderrName))
		}
	}()

	runCtx, cancel := context.WithTimeout(ctx, normalized.Limits.Timeout)
	defer cancel()
	command := exec.Command(normalized.Executable, normalized.Args...)
	command.Dir = normalized.Dir
	command.Env = append([]string{}, normalized.Env...)
	configureProcess(command)
	stdoutPipe, err := command.StdoutPipe()
	if err != nil {
		return Result{}, core.NewError(core.Internal, "process execution", "unable to create stdout pipe", err, false)
	}
	stderrPipe, err := command.StderrPipe()
	if err != nil {
		return Result{}, core.NewError(core.Internal, "process execution", "unable to create stderr pipe", err, false)
	}
	if err := command.Start(); err != nil {
		return Result{}, mapStartError(err)
	}
	cleanupLogs = false

	result := Result{
		Executable:    normalized.Executable,
		Args:          sanitizeArguments(normalized.Args),
		PID:           command.Process.Pid,
		ExitCode:      -1,
		StartedAt:     time.Now().UTC(),
		StdoutLogPath: stdoutName,
		StderrLogPath: stderrName,
	}
	budget := newOutputBudget(normalized.Limits.MaxOutputBytes)
	stdoutWriter := newBoundedLogWriter(stdoutFile, budget)
	stderrWriter := newBoundedLogWriter(stderrFile, budget)
	stdoutDone := make(chan struct{})
	var stdoutErr, stderrErr error
	go func() {
		_, stdoutErr = copyToLog(stdoutWriter, stdoutPipe)
		if flushErr := stdoutWriter.Flush(); stdoutErr == nil {
			stdoutErr = flushErr
		}
		if stdoutErr != nil {
			cancel()
		}
		close(stdoutDone)
	}()
	stderrDone := make(chan struct{})
	go func() {
		_, stderrErr = copyToLog(stderrWriter, stderrPipe)
		if flushErr := stderrWriter.Flush(); stderrErr == nil {
			stderrErr = flushErr
		}
		if stderrErr != nil {
			cancel()
		}
		close(stderrDone)
	}()

	processDone := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-runCtx.Done():
			terminateProcessGroup(command.Process.Pid, normalized.Limits.TerminationGrace)
		case <-processDone:
		}
	}()

	<-stdoutDone
	<-stderrDone
	waitErr := command.Wait()
	close(processDone)
	<-watchDone
	result.FinishedAt = time.Now().UTC()
	result.Duration = result.FinishedAt.Sub(result.StartedAt)
	result.StdoutBytes = stdoutWriter.Bytes()
	result.StderrBytes = stderrWriter.Bytes()
	result.StdoutTruncated = stdoutWriter.Truncated()
	result.StderrTruncated = stderrWriter.Truncated()
	result.OutputLimitHit = result.StdoutTruncated || result.StderrTruncated
	result.ExitCode, result.Signal = processExitState(command.ProcessState)
	if err := stdoutFile.Close(); err != nil && stdoutErr == nil {
		stdoutErr = err
	}
	if err := stderrFile.Close(); err != nil && stderrErr == nil {
		stderrErr = err
	}
	if stdoutErr != nil && !errors.Is(stdoutErr, errOutputLimit) {
		return result, core.NewError(core.ToolExecution, "process stdout", "unable to capture process stdout", stdoutErr, false)
	}
	if stderrErr != nil && !errors.Is(stderrErr, errOutputLimit) {
		return result, core.NewError(core.ToolExecution, "process stderr", "unable to capture process stderr", stderrErr, false)
	}
	if result.OutputLimitHit {
		return result, core.NewError(core.ToolExecution, "process execution", "process output limit exceeded", errOutputLimit, false)
	}
	if contextErr := runCtx.Err(); contextErr != nil {
		result.TimedOut = errors.Is(contextErr, context.DeadlineExceeded)
		result.Cancelled = errors.Is(contextErr, context.Canceled)
		return result, mapContextError(contextErr)
	}
	if waitErr != nil {
		// The child may observe the termination signal and exit before the
		// derived context's cancellation is scheduled through its watcher. In
		// that race, preserve the caller's already-recorded cancellation instead
		// of misreporting the signal-induced non-zero exit as a tool failure.
		if contextErr := ctx.Err(); contextErr != nil {
			result.TimedOut = errors.Is(contextErr, context.DeadlineExceeded)
			result.Cancelled = errors.Is(contextErr, context.Canceled)
			return result, mapContextError(contextErr)
		}
		return result, core.NewError(core.ToolExecution, "process execution", "controlled tool exited unsuccessfully", waitErr, false)
	}
	return result, nil
}

func validateRequest(request Request) (Request, error) {
	if request.Executable == "" || !filepath.IsAbs(request.Executable) || hasNUL(request.Executable) {
		return Request{}, invalid("process execution", "executable must be an absolute path without NUL bytes")
	}
	resolvedExecutable, err := filepath.EvalSymlinks(request.Executable)
	if err != nil {
		return Request{}, core.NewError(core.MissingDependency, "process execution", "configured executable is unavailable", err, false)
	}
	info, err := os.Stat(resolvedExecutable)
	if err != nil {
		return Request{}, core.NewError(core.MissingDependency, "process execution", "configured executable is unavailable", err, false)
	}
	if !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return Request{}, invalid("process execution", "configured executable is not a regular executable file")
	}
	request.Executable = resolvedExecutable
	request.Args = append([]string(nil), request.Args...)
	if len(request.Args) > maxArgumentCount {
		return Request{}, invalid("process execution", "process argument count exceeds the supported bound")
	}
	argumentTotalBytes := 0
	for _, argument := range request.Args {
		if hasNUL(argument) || !utf8.ValidString(argument) {
			return Request{}, invalid("process execution", "process arguments must be valid UTF-8 without NUL bytes")
		}
		if len(argument) > maxArgumentBytes || argumentTotalBytes > maxArgumentTotalBytes-len(argument) {
			return Request{}, invalid("process execution", "process argument size exceeds the supported bound")
		}
		argumentTotalBytes += len(argument)
	}
	request.Env = append([]string{}, request.Env...)
	seenEnvironment := make(map[string]struct{}, len(request.Env))
	for _, entry := range request.Env {
		if hasNUL(entry) || !utf8.ValidString(entry) || strings.ContainsAny(entry, "\r\n") {
			return Request{}, invalid("process execution", "process environment contains an unsafe byte")
		}
		name, _, ok := strings.Cut(entry, "=")
		if !ok || name == "" || strings.Contains(name, "=") {
			return Request{}, invalid("process execution", "process environment entries must use unique NAME=value pairs")
		}
		if _, exists := seenEnvironment[name]; exists {
			return Request{}, invalid("process execution", "process environment contains duplicate names")
		}
		seenEnvironment[name] = struct{}{}
	}
	request.Dir, err = validateDirectory(request.Dir, "working directory")
	if err != nil {
		return Request{}, err
	}
	request.LogDir, err = validatePrivateDirectory(request.LogDir)
	if err != nil {
		return Request{}, err
	}
	if request.Limits.Timeout <= 0 || request.Limits.Timeout > maxProcessTimeout {
		return Request{}, invalid("process execution", "process timeout is outside the supported bounds")
	}
	if request.Limits.MaxOutputBytes <= 0 || request.Limits.MaxOutputBytes > maxOutputBytes {
		return Request{}, invalid("process execution", "process output limit is outside the supported bounds")
	}
	if request.Limits.TerminationGrace <= 0 || request.Limits.TerminationGrace > maxTerminationGrace {
		return Request{}, invalid("process execution", "process termination grace is outside the supported bounds")
	}
	return request, nil
}

func validateDirectory(path, label string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || hasNUL(path) {
		return "", invalid("process execution", fmt.Sprintf("%s must be an absolute path without NUL bytes", label))
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", invalid("process execution", fmt.Sprintf("%s is unavailable", label))
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", invalid("process execution", fmt.Sprintf("%s is not a directory", label))
	}
	return resolved, nil
}

func validatePrivateDirectory(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", invalid("process execution", "log directory is unavailable")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", invalid("process execution", "log directory must not be a symlink")
	}
	resolved, err := validateDirectory(path, "log directory")
	if err != nil {
		return "", err
	}
	info, err = os.Stat(resolved)
	if err != nil {
		return "", invalid("process execution", "log directory is unavailable")
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", invalid("process execution", "log directory must not be accessible by group or other users")
	}
	return resolved, nil
}

func mapStartError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return core.NewError(core.MissingDependency, "process execution", "configured executable is unavailable", err, false)
	}
	return core.NewError(core.ToolExecution, "process execution", "controlled tool could not start", err, false)
}

func mapContextError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return core.NewError(core.Timeout, "process execution", "controlled tool timed out", err, false)
	case errors.Is(err, context.Canceled):
		return core.NewError(core.Cancelled, "process execution", "controlled tool was cancelled", err, false)
	default:
		return core.NewError(core.Internal, "process execution", "controlled tool context failed", err, false)
	}
}

func invalid(operation, message string) error {
	return core.NewError(core.InvalidInput, operation, message, nil, false)
}

func hasNUL(value string) bool {
	return strings.IndexByte(value, 0) >= 0
}

func sanitizeArguments(arguments []string) []string {
	sanitized := make([]string, len(arguments))
	totalBytes := 0
	redactNext := false
	for index, argument := range arguments {
		if totalBytes >= maxResultArgumentBytes {
			continue
		}
		value := string(redactLog([]byte(argument)))
		if redactNext {
			value = "[REDACTED]"
			redactNext = false
		}
		remaining := maxResultArgumentBytes - totalBytes
		if len(value) > remaining {
			value = truncateArgument(value, remaining)
		}
		sanitized[index] = value
		totalBytes += len(value)
		redactNext = sensitiveArgFlag.MatchString(argument) || sensitiveArgName.MatchString(strings.TrimSpace(argument))
	}
	return sanitized
}

func truncateArgument(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	if limit <= len(truncatedArgument) {
		return truncatedArgument[:limit]
	}
	prefixLimit := limit - len(truncatedArgument)
	for prefixLimit > 0 && !utf8.ValidString(value[:prefixLimit]) {
		prefixLimit--
	}
	return value[:prefixLimit] + truncatedArgument
}
