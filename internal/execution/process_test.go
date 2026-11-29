package execution

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestExecutorRunsExactArgumentsAndExplicitEnvironment(t *testing.T) {
	printf := systemExecutable(t, "printf")
	logDir := privateTempDir(t)
	workDir := t.TempDir()
	request := Request{
		Executable: printf,
		Args:       []string{"%s\n", "alpha; touch should-not-exist", "two words"},
		Env:        []string{"CTFKITED_VISIBLE=allowed"},
		Dir:        workDir,
		LogDir:     logDir,
		Limits:     DefaultLimits(),
	}
	result, err := NewExecutor().Run(context.Background(), request)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	output := readLog(t, logDir, result.StdoutLogPath)
	if !strings.Contains(output, "alpha; touch should-not-exist") || !strings.Contains(output, "two words") {
		t.Fatalf("stdout = %q, want exact arguments", output)
	}
	if _, err := os.Stat(filepath.Join(workDir, "should-not-exist")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shell-like argument created a file: %v", err)
	}

	envExecutable := systemExecutable(t, "env")
	environmentRequest := request
	environmentRequest.Executable = envExecutable
	environmentRequest.Args = nil
	os.Setenv("CTFKITED_PARENT_SECRET", "must-not-inherit")
	defer os.Unsetenv("CTFKITED_PARENT_SECRET")
	environmentResult, err := NewExecutor().Run(context.Background(), environmentRequest)
	if err != nil {
		t.Fatalf("environment Run() error = %v", err)
	}
	environmentOutput := readLog(t, logDir, environmentResult.StdoutLogPath)
	if !strings.Contains(environmentOutput, "CTFKITED_VISIBLE=allowed") || strings.Contains(environmentOutput, "CTFKITED_PARENT_SECRET") {
		t.Fatalf("explicit environment output = %q, want inherited environment excluded", environmentOutput)
	}
}

func TestExecutorBoundsAndSanitizesLogs(t *testing.T) {
	logDir := privateTempDir(t)
	request := basicRequest(t, helperExecutable(t), logDir)
	request.Args = []string{"-test.run=^TestHelperProcess$"}
	request.Env = []string{"CTFKITED_HELPER=1", "CTFKITED_HELPER_MODE=output-limit"}
	request.Limits.MaxOutputBytes = 512
	result, err := NewExecutor().Run(context.Background(), request)
	if core.KindOf(err) != core.ToolExecution || !result.OutputLimitHit {
		t.Fatalf("Run() result = %#v, error = %v; want bounded output failure", result, err)
	}
	stdout := readLog(t, logDir, result.StdoutLogPath)
	stderr := readLog(t, logDir, result.StderrLogPath)
	if strings.Contains(stdout, "secret-token") || strings.Contains(stderr, "secret-cookie") {
		t.Fatalf("logs contain sensitive output: stdout=%q stderr=%q", stdout, stderr)
	}
	for _, path := range []string{filepath.Join(logDir, result.StdoutLogPath), filepath.Join(logDir, result.StderrLogPath)} {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("Stat(%q) error = %v", path, statErr)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("log %q permissions = %o, want 600", path, info.Mode().Perm())
		}
	}
}

func TestExecutorSanitizesResultArguments(t *testing.T) {
	request := basicRequest(t, systemExecutable(t, "printf"), privateTempDir(t))
	request.Executable = systemExecutable(t, "printf")
	request.Args = []string{
		"%s\n",
		"Authorization: Bearer secret-token",
		"https://alice:url-password@example.test/?token=query-secret&next=1",
		"--password",
		"split-secret",
	}
	result, err := NewExecutor().Run(context.Background(), request)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	identity := strings.Join(result.Args, "\n")
	for _, secret := range []string{"secret-token", "url-password", "query-secret", "split-secret"} {
		if strings.Contains(identity, secret) {
			t.Fatalf("result arguments contain %q: %q", secret, identity)
		}
	}
	if !strings.Contains(identity, "[REDACTED]") {
		t.Fatalf("result arguments = %q, want redaction marker", identity)
	}
}

func TestExecutorCapturesSignalMetadata(t *testing.T) {
	request := basicRequest(t, helperExecutable(t), privateTempDir(t))
	request.Args = []string{"-test.run=^TestHelperProcess$"}
	request.Env = []string{"CTFKITED_HELPER=1", "CTFKITED_HELPER_MODE=signal"}
	result, err := NewExecutor().Run(context.Background(), request)
	if core.KindOf(err) != core.ToolExecution || result.Signal == "" {
		t.Fatalf("signal result = %#v, error = %v; want tool failure with signal metadata", result, err)
	}
}

func TestExecutorMapsExitTimeoutAndCancellation(t *testing.T) {
	executor := NewExecutor()
	falseRequest := basicRequest(t, systemExecutable(t, "false"), privateTempDir(t))
	falseResult, err := executor.Run(context.Background(), falseRequest)
	if core.KindOf(err) != core.ToolExecution || falseResult.ExitCode != 1 {
		t.Fatalf("exit result = %#v, error = %v; want tool failure and code 1", falseResult, err)
	}

	activeCancelContext, cancel := context.WithCancel(context.Background())
	activeCancelResult := make(chan struct {
		result Result
		err    error
	}, 1)
	activeCancelLogDir := privateTempDir(t)
	activeCancelStartFile := filepath.Join(activeCancelLogDir, "started")
	activeCancelRequest := basicRequest(t, helperExecutable(t), activeCancelLogDir)
	activeCancelRequest.Args = []string{"-test.run=^TestHelperProcess$"}
	activeCancelRequest.Env = []string{"CTFKITED_HELPER=1", "CTFKITED_HELPER_MODE=wait", "CTFKITED_START_FILE=" + activeCancelStartFile}
	go func() {
		result, err := executor.Run(activeCancelContext, activeCancelRequest)
		activeCancelResult <- struct {
			result Result
			err    error
		}{result: result, err: err}
	}()
	startDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(startDeadline) {
		if _, err := os.Stat(activeCancelStartFile); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(activeCancelStartFile); err != nil {
		cancel()
		<-activeCancelResult
		t.Fatalf("active cancellation helper did not start: %v", err)
	}
	cancel()
	select {
	case outcome := <-activeCancelResult:
		if core.KindOf(outcome.err) != core.Cancelled || !outcome.result.Cancelled {
			t.Fatalf("active cancellation result = %#v, error = %v; want cancelled", outcome.result, outcome.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active cancellation did not return")
	}

	timeoutRequest := basicRequest(t, systemExecutable(t, "sleep"), privateTempDir(t))
	timeoutRequest.Args = []string{"5"}
	timeoutRequest.Limits.Timeout = 10 * time.Millisecond
	timeoutResult, err := executor.Run(context.Background(), timeoutRequest)
	if core.KindOf(err) != core.Timeout || !timeoutResult.TimedOut {
		t.Fatalf("timeout result = %#v, error = %v; want timeout", timeoutResult, err)
	}

	cancelContext, cancel := context.WithCancel(context.Background())
	cancel()
	cancelResult, err := executor.Run(cancelContext, basicRequest(t, systemExecutable(t, "sleep"), privateTempDir(t)))
	if core.KindOf(err) != core.Cancelled || cancelResult.PID != 0 {
		t.Fatalf("cancel result = %#v, error = %v; want pre-start cancellation", cancelResult, err)
	}
}

func TestExecutorTerminatesOwnedProcessGroup(t *testing.T) {
	sleep := systemExecutable(t, "sleep")
	parent := exec.Command(sleep, "5")
	configureProcess(parent)
	if err := parent.Start(); err != nil {
		t.Fatalf("parent.Start() error = %v", err)
	}
	child := exec.Command(sleep, "5")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: parent.Process.Pid}
	if err := child.Start(); err != nil {
		terminateProcessGroup(parent.Process.Pid, time.Millisecond)
		_ = parent.Wait()
		t.Fatalf("child.Start() error = %v", err)
	}
	terminateProcessGroup(parent.Process.Pid, time.Millisecond)
	_ = parent.Wait()
	_ = child.Wait()
	if !processStopped(parent.Process.Pid) || !processStopped(child.Process.Pid) {
		t.Fatal("owned process group remained running after termination")
	}
}

func TestExecutorDrainsConcurrentStreams(t *testing.T) {
	request := basicRequest(t, helperExecutable(t), privateTempDir(t))
	request.Args = []string{"-test.run=^TestHelperProcess$"}
	request.Env = []string{"CTFKITED_HELPER=1", "CTFKITED_HELPER_MODE=dual-output"}
	request.Limits.MaxOutputBytes = 256 * 1024
	result, err := NewExecutor().Run(context.Background(), request)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if result.StdoutBytes == 0 || result.StderrBytes == 0 {
		t.Fatalf("stream byte counts = stdout %d, stderr %d; want both streams drained", result.StdoutBytes, result.StderrBytes)
	}
}

func TestExecutorCleansDescendantsOnCancellation(t *testing.T) {
	logDir := privateTempDir(t)
	pidFile := filepath.Join(logDir, "child.pid")
	request := basicRequest(t, helperExecutable(t), logDir)
	request.Args = []string{"-test.run=^TestHelperProcess$"}
	request.Env = []string{"CTFKITED_HELPER=1", "CTFKITED_HELPER_MODE=descendant", "CTFKITED_CHILD_PID_FILE=" + pidFile}
	contextValue, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct {
		result Result
		err    error
	}, 1)
	go func() {
		result, err := NewExecutor().Run(contextValue, request)
		done <- struct {
			result Result
			err    error
		}{result: result, err: err}
	}()

	var childPID int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(pidFile)
		if err == nil {
			childPID, err = strconv.Atoi(strings.TrimSpace(string(data)))
			if err == nil && childPID > 0 {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if childPID <= 0 {
		cancel()
		<-done
		t.Fatal("descendant helper did not publish a child PID")
	}
	cancel()
	outcome := <-done
	if core.KindOf(outcome.err) != core.Cancelled || !outcome.result.Cancelled {
		t.Fatalf("descendant cancellation result = %#v, error = %v; want cancelled", outcome.result, outcome.err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !processStopped(childPID) {
		time.Sleep(5 * time.Millisecond)
	}
	if !processStopped(childPID) {
		t.Fatalf("descendant process %d remained running", childPID)
	}
}

func TestExecutorRejectsUnsafeRequests(t *testing.T) {
	base := basicRequest(t, systemExecutable(t, "printf"), privateTempDir(t))
	tests := []struct {
		name   string
		mutate func(*Request)
	}{
		{name: "relative executable", mutate: func(request *Request) { request.Executable = "tool" }},
		{name: "NUL executable", mutate: func(request *Request) { request.Executable += "\x00" }},
		{name: "relative directory", mutate: func(request *Request) { request.Dir = "." }},
		{name: "duplicate environment", mutate: func(request *Request) { request.Env = append(request.Env, request.Env[0]) }},
		{name: "environment newline", mutate: func(request *Request) { request.Env = []string{"BAD=value\n"} }},
		{name: "environment NUL", mutate: func(request *Request) { request.Env = []string{"BAD\x00=value"} }},
		{name: "invalid UTF-8 argument", mutate: func(request *Request) { request.Args = []string{string([]byte{0xff})} }},
		{name: "NUL argument", mutate: func(request *Request) { request.Args = []string{"bad\x00"} }},
		{name: "NUL working directory", mutate: func(request *Request) { request.Dir += "\x00" }},
		{name: "NUL log directory", mutate: func(request *Request) { request.LogDir += "\x00" }},
		{name: "too many arguments", mutate: func(request *Request) { request.Args = make([]string, maxArgumentCount+1) }},
		{name: "argument too long", mutate: func(request *Request) { request.Args = []string{strings.Repeat("x", maxArgumentBytes+1)} }},
		{name: "arguments too large", mutate: func(request *Request) { request.Args = []string{strings.Repeat("x", maxArgumentTotalBytes+1)} }},
		{name: "invalid output limit", mutate: func(request *Request) { request.Limits.MaxOutputBytes = 0 }},
		{name: "insecure log directory", mutate: func(request *Request) { request.LogDir = "/tmp" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := base
			request.Args = append([]string(nil), base.Args...)
			request.Env = append([]string(nil), base.Env...)
			test.mutate(&request)
			if _, err := NewExecutor().Run(context.Background(), request); core.KindOf(err) != core.InvalidInput {
				t.Fatalf("Run() error kind = %q, want %q; error = %v", core.KindOf(err), core.InvalidInput, err)
			}
		})
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("CTFKITED_HELPER") != "1" {
		return
	}
	switch os.Getenv("CTFKITED_HELPER_MODE") {
	case "dual-output":
		_, _ = os.Stdout.Write([]byte(strings.Repeat("stdout-", 16384)))
		_, _ = os.Stderr.Write([]byte(strings.Repeat("stderr-", 16384)))
	case "output-limit":
		_, _ = os.Stdout.Write([]byte("Authorization: Bearer secret-token\ncookie: session=secret-cookie\n"))
		_, _ = os.Stdout.Write([]byte(strings.Repeat("output-", 2048)))
	case "signal":
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {}
	case "wait":
		_ = os.WriteFile(os.Getenv("CTFKITED_START_FILE"), []byte("started"), 0600)
		terminated := make(chan os.Signal, 1)
		signal.Notify(terminated, syscall.SIGTERM)
		<-terminated
		signal.Stop(terminated)
	case "descendant":
		child := exec.Command(systemExecutable(t, "sleep"), "5")
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		pidFile := os.Getenv("CTFKITED_CHILD_PID_FILE")
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0600)
		_ = child.Wait()
	}
}

func TestExecutorRejectsSymlinkLogDirectory(t *testing.T) {
	target := privateTempDir(t)
	link := filepath.Join(t.TempDir(), "log-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	request := basicRequest(t, systemExecutable(t, "printf"), target)
	request.LogDir = link
	if _, err := NewExecutor().Run(context.Background(), request); core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Run() error kind = %q, want %q; error = %v", core.KindOf(err), core.InvalidInput, err)
	}
}

func basicRequest(t *testing.T, executable, logDir string) Request {
	t.Helper()
	return Request{
		Executable: executable,
		Env:        []string{"CTFKITED_TEST=1"},
		Dir:        t.TempDir(),
		LogDir:     logDir,
		Limits:     DefaultLimits(),
	}
}

func systemExecutable(t *testing.T, name string) string {
	t.Helper()
	for _, path := range []string{"/bin/" + name, "/usr/bin/" + name} {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 {
			return path
		}
	}
	t.Fatalf("system helper %q is unavailable", name)
	return ""
}

func helperExecutable(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatalf("Abs(%q) error = %v", os.Args[0], err)
	}
	return path
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatalf("Chmod(%q) error = %v", directory, err)
	}
	return directory
}

func processStopped(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	state, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	fields := strings.Fields(string(state))
	return len(fields) > 2 && fields[2] == "Z"
}

func readLog(t *testing.T, directory, relativePath string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(directory, relativePath))
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", relativePath, err)
	}
	return string(contents)
}
