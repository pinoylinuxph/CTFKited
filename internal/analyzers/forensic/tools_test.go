package forensic

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/execution"
)

func TestToolInventoryListsFixedReadOnlyAdapters(t *testing.T) {
	tools := NewToolInventory().List()
	if len(tools) != 8 {
		t.Fatalf("inventory length = %d, want eight optional adapters", len(tools))
	}
	for index, tool := range tools {
		if !tool.ReadOnly || tool.Extraction || tool.ID == "" || tool.ExecutableName == "" || tool.Purpose == "" || len(tool.VersionArgs) == 0 || len(tool.SupportedVersionPrefixes) == 0 || !tool.AllowUnknownVersion || tool.Parser == "" || tool.Limits.Timeout <= 0 || tool.Limits.MaxOutputBytes <= 0 || tool.Limits.TerminationGrace <= 0 {
			t.Fatalf("inventory[%d] = %#v, want bounded read-only specification", index, tool)
		}
		if index > 0 && tools[index-1].ID >= tool.ID {
			t.Fatalf("inventory order = %#v, want deterministic ID order", tools)
		}
	}
}

func TestBuildToolRequestUsesExactReadOnlyArguments(t *testing.T) {
	path := makeExecutable(t)
	input := filepath.Join(t.TempDir(), "fixture.bin")
	working := t.TempDir()
	logs := privateTestDir(t)
	tests := []struct {
		id   ToolID
		args []string
	}{
		{ToolFile, []string{"--brief", "--mime-type", "--", input}},
		{ToolStrings, []string{"-n", "4", "--", input}},
		{ToolExiftool, []string{"-j", "-S", "--", input}},
		{ToolBinwalk, []string{"--signature", "--quiet", "--", input}},
		{ToolXXD, []string{"-g", "1", "-l", "4096", "--", input}},
		{Tool7Z, []string{"l", "-slt", "-bd", "--", input}},
		{ToolTShark, []string{"-r", input}},
		{ToolPDFInfo, []string{"--", input}},
	}
	for _, test := range tests {
		t.Run(string(test.id), func(t *testing.T) {
			request, err := NewToolInventory().BuildToolRequest(ToolRequest{ToolID: test.id, Executable: path, InputPath: input, WorkingDir: working, LogDir: logs, Environment: []string{"LC_ALL=C"}})
			if err != nil {
				t.Fatalf("BuildToolRequest() error = %v", err)
			}
			if strings.Join(request.Args, "\x00") != strings.Join(test.args, "\x00") || len(request.Env) != 1 || request.Env[0] != "LC_ALL=C" {
				t.Fatalf("request = %#v, want exact bounded argv/environment", request)
			}
		})
	}
}

func TestToolInventoryRejectsUnsafeAndUnavailableExecutables(t *testing.T) {
	inventory := NewToolInventory()
	if _, err := inventory.Bind(ToolFile, "file"); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("relative executable error = %v, want invalid input", err)
	}
	if _, err := inventory.Bind(ToolFile, filepath.Join(t.TempDir(), "missing")); err == nil || core.KindOf(err) != core.MissingDependency {
		t.Fatalf("missing executable error = %v, want missing dependency", err)
	}
	if _, err := inventory.Bind(ToolID("unknown"), "/bin/true"); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("unknown tool error = %v, want invalid input", err)
	}
}

func TestParseToolOutputIsBoundedSanitizedAndProvenanced(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	fileResult, err := ParseToolOutput(ToolFile, "file-1", hash, []byte("application/pdf\n"))
	if err != nil || len(fileResult.Observations) != 1 || fileResult.Observations[0].Method != "file.mime-type" || fileResult.Observations[0].SourceSHA256 != hash {
		t.Fatalf("file parse = %#v, error = %v", fileResult, err)
	}
	stringsResult, err := ParseToolOutput(ToolStrings, "strings-1", hash, []byte("alpha\npassword=secret\nAuthorization: Bearer secret-token\n"))
	if err != nil || len(stringsResult.Observations) != 3 || strings.Contains(stringsResult.Observations[1].Value, "secret") || strings.Contains(stringsResult.Observations[2].Value, "secret") || stringsResult.Observations[1].VerificationState != core.VerificationHeuristic {
		t.Fatalf("strings parse = %#v, error = %v", stringsResult, err)
	}
	exifResult, err := ParseToolOutput(ToolExiftool, "12", hash, []byte(`[{"FileName":"fixture.bin","Token":"secret"}]`))
	if err != nil || len(exifResult.Observations) != 2 || strings.Contains(exifResult.Observations[1].Value, "secret") {
		t.Fatalf("exiftool parse = %#v, error = %v", exifResult, err)
	}
	if _, err := ParseToolOutput(ToolExiftool, "12", hash, []byte("{")); err == nil || core.KindOf(err) != core.Parser {
		t.Fatalf("malformed exiftool parse error = %v, want parser error", err)
	}
	quotedResult, err := ParseToolOutput(ToolStrings, "strings-1", hash, []byte(`{"token":"secret","Authorization": "Bearer secret-token"}`))
	if err != nil || len(quotedResult.Observations) != 1 || strings.Contains(quotedResult.Observations[0].Value, "secret") {
		t.Fatalf("quoted sensitive parse = %#v, error = %v, want redacted value", quotedResult, err)
	}
}

func TestParseToolVersionAndOutputBounds(t *testing.T) {
	version, err := ParseToolVersion([]byte("tool version 1.2\nextra"))
	if err != nil || version != "tool version 1.2" {
		t.Fatalf("ParseToolVersion() = %q, error = %v", version, err)
	}
	if _, err := ParseToolVersion(make([]byte, maxToolParseBytes+1)); err == nil || core.KindOf(err) != core.Parser {
		t.Fatalf("oversized version error = %v, want parser error", err)
	}
	lines := make([]string, maxToolObservation+1)
	for index := range lines {
		lines[index] = "candidate"
	}
	bounded, err := ParseToolOutput(ToolStrings, "strings-1", "", []byte(strings.Join(lines, "\n")))
	if err != nil || !bounded.Partial || len(bounded.Observations) != maxToolObservation || !bounded.Observations[0].Partial {
		t.Fatalf("observation-cap parse = %#v, error = %v, want explicit partial state", bounded, err)
	}
	complete, err := ParseToolOutput(ToolStrings, "strings-1", "", []byte("one\ntwo\n"))
	if err != nil || complete.Partial || complete.Observations[0].Partial {
		t.Fatalf("complete parse = %#v, error = %v, want non-partial state", complete, err)
	}
}

func TestRunToolDelegatesToControlledRunnerAndPreservesNativeFallback(t *testing.T) {
	path := makeExecutable(t)
	input := filepath.Join(t.TempDir(), "fixture.bin")
	logDir := privateTestDir(t)
	limits := execution.Limits{Timeout: 3 * time.Second, MaxOutputBytes: 1024, TerminationGrace: 200 * time.Millisecond}
	runner := &recordingToolRunner{result: execution.Result{StdoutBytes: 3}, stdout: []byte("application/pdf\n")}
	request := ToolRequest{ToolID: ToolFile, Executable: path, InputPath: input, SourceSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Version: "file-1", WorkingDir: t.TempDir(), LogDir: logDir, Limits: limits}
	ctx := context.WithValue(context.Background(), contextKey("request"), "marker")
	result, err := New().RunOptionalTool(ctx, runner, request)
	if err != nil || result.ToolID != ToolFile || result.Version != "file-1" || len(result.Observations) != 1 || result.Observations[0].SourceSHA256 != request.SourceSHA256 || runner.request.Executable != path || runner.request.Args[len(runner.request.Args)-1] != input {
		t.Fatalf("RunOptionalTool() = %#v, error = %v, request = %#v", result, err, runner.request)
	}
	if runner.request.Limits != limits || runner.contextValue != "marker" {
		t.Fatalf("runner forwarding = limits %#v context %v, want %#v marker", runner.request.Limits, runner.contextValue, limits)
	}
	for _, test := range []struct {
		name string
		kind core.Kind
	}{
		{name: "cancelled", kind: core.Cancelled},
		{name: "timeout", kind: core.Timeout},
		{name: "output-limit", kind: core.ToolExecution},
	} {
		t.Run(test.name, func(t *testing.T) {
			failing := &recordingToolRunner{err: core.NewError(test.kind, "tool", "optional tool failed", nil, false)}
			failed, err := New().RunOptionalTool(context.Background(), failing, request)
			if err == nil || !failed.Partial || len(failed.Warnings) != 1 {
				t.Fatalf("failed optional run = %#v, error = %v, want bounded partial warning", failed, err)
			}
			if failing.request.Limits != limits {
				t.Fatalf("failing runner limits = %#v, want %#v", failing.request.Limits, limits)
			}
		})
	}
}

func TestBuildToolRequestRejectsMalformedBoundaryValues(t *testing.T) {
	path := makeExecutable(t)
	input := filepath.Join(t.TempDir(), "fixture.bin")
	working := t.TempDir()
	logs := privateTestDir(t)
	base := ToolRequest{ToolID: ToolFile, Executable: path, InputPath: input, WorkingDir: working, LogDir: logs}
	for _, test := range []struct {
		name string
		edit func(*ToolRequest)
	}{
		{name: "invalid-hash", edit: func(request *ToolRequest) { request.SourceSHA256 = "hash" }},
		{name: "relative-working-directory", edit: func(request *ToolRequest) { request.WorkingDir = "relative" }},
		{name: "partial-limits", edit: func(request *ToolRequest) { request.Limits = execution.Limits{Timeout: time.Second} }},
		{name: "malformed-environment", edit: func(request *ToolRequest) { request.Environment = []string{"LC_ALL"} }},
		{name: "duplicate-environment", edit: func(request *ToolRequest) { request.Environment = []string{"LC_ALL=C", "LC_ALL=POSIX"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := base
			test.edit(&request)
			if _, err := NewToolInventory().BuildToolRequest(request); err == nil || core.KindOf(err) != core.InvalidInput {
				t.Fatalf("BuildToolRequest() error = %v, want invalid input", err)
			}
		})
	}
}

func TestRunToolRejectsUnsupportedVersion(t *testing.T) {
	path := makeExecutable(t)
	request := ToolRequest{ToolID: ToolFile, Executable: path, InputPath: filepath.Join(t.TempDir(), "fixture.bin"), Version: "ancient", WorkingDir: t.TempDir(), LogDir: privateTestDir(t)}
	runner := &recordingToolRunner{stdout: []byte("application/pdf\n")}
	result, err := NewToolInventory().RunTool(context.Background(), runner, request)
	if err == nil || core.KindOf(err) != core.UnsupportedInput || !result.Partial || len(result.Warnings) != 1 || runner.request.Executable != "" {
		t.Fatalf("unsupported version result = %#v, error = %v, request = %#v", result, err, runner.request)
	}
}

type contextKey string

type recordingToolRunner struct {
	request      execution.Request
	result       execution.Result
	err          error
	stdout       []byte
	contextValue any
}

func (runner *recordingToolRunner) Run(ctx context.Context, request execution.Request) (execution.Result, error) {
	runner.request = request
	runner.contextValue = ctx.Value(contextKey("request"))
	if runner.err == nil {
		if err := os.WriteFile(filepath.Join(request.LogDir, "stdout.log"), runner.stdout, 0600); err != nil {
			return execution.Result{}, err
		}
		runner.result.StdoutLogPath = "stdout.log"
	}
	return runner.result, runner.err
}

func makeExecutable(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("placeholder"), 0o700); err != nil {
		t.Fatalf("write executable fixture: %v", err)
	}
	return path
}

func privateTestDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatalf("chmod private test directory: %v", err)
	}
	return path
}
