package forensic

import (
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/execution"
)

const (
	maxToolPathBytes      = 4096
	maxToolHashBytes      = 128
	maxToolWarningBytes   = 256
	maxToolObservation    = 4096
	maxToolValueBytes     = 4096
	maxToolParseBytes     = 64 * 1024
	maxToolEnvironment    = 64
	maxToolEnvironmentKey = 128
)

// ToolID identifies one fixed optional forensic adapter.
type ToolID string

const (
	ToolFile     ToolID = "file"
	ToolStrings  ToolID = "strings"
	ToolExiftool ToolID = "exiftool"
	ToolBinwalk  ToolID = "binwalk"
	ToolXXD      ToolID = "xxd"
	Tool7Z       ToolID = "7z"
	ToolTShark   ToolID = "tshark"
	ToolPDFInfo  ToolID = "pdfinfo"
)

// ToolSpec is the fixed, read-only contract for one optional executable.
type ToolSpec struct {
	ID                       ToolID
	ExecutableName           string
	Purpose                  string
	VersionArgs              []string
	SupportedVersionPrefixes []string
	AllowUnknownVersion      bool
	Parser                   string
	Limits                   execution.Limits
	ReadOnly                 bool
	Extraction               bool
}

// BoundTool associates a fixed specification with a trusted absolute
// executable path. The executor performs the final filesystem validation.
type BoundTool struct {
	Spec       ToolSpec
	Executable string
}

// ToolInventory contains only the approved optional forensic tools.
type ToolInventory struct {
	specs map[ToolID]ToolSpec
}

// NewToolInventory returns an immutable-by-convention fixed inventory.
func NewToolInventory() ToolInventory {
	limits := execution.Limits{Timeout: 120 * time.Second, MaxOutputBytes: maxToolParseBytes, TerminationGrace: time.Second}
	specifications := []ToolSpec{
		{ID: ToolFile, ExecutableName: "file", Purpose: "advisory MIME and type metadata", VersionArgs: []string{"--version"}, SupportedVersionPrefixes: []string{"file ", "file-"}, AllowUnknownVersion: true, Parser: "file.mime-type", Limits: limits, ReadOnly: true},
		{ID: ToolStrings, ExecutableName: "strings", Purpose: "additive printable-string observations", VersionArgs: []string{"--version"}, SupportedVersionPrefixes: []string{"GNU strings", "strings "}, AllowUnknownVersion: true, Parser: "strings.output", Limits: limits, ReadOnly: true},
		{ID: ToolExiftool, ExecutableName: "exiftool", Purpose: "read-only metadata observations", VersionArgs: []string{"-ver"}, SupportedVersionPrefixes: []string{"12", "13", "14", "15"}, AllowUnknownVersion: true, Parser: "exiftool.metadata", Limits: limits, ReadOnly: true},
		{ID: ToolBinwalk, ExecutableName: "binwalk", Purpose: "read-only signature listing", VersionArgs: []string{"--version"}, SupportedVersionPrefixes: []string{"binwalk", "2."}, AllowUnknownVersion: true, Parser: "binwalk.signature", Limits: limits, ReadOnly: true},
		{ID: ToolXXD, ExecutableName: "xxd", Purpose: "bounded hexadecimal prefix observation", VersionArgs: []string{"-version"}, SupportedVersionPrefixes: []string{"xxd", "2."}, AllowUnknownVersion: true, Parser: "xxd.prefix", Limits: limits, ReadOnly: true},
		{ID: Tool7Z, ExecutableName: "7z", Purpose: "read-only archive metadata listing", VersionArgs: []string{"-version"}, SupportedVersionPrefixes: []string{"7-Zip", "7z"}, AllowUnknownVersion: true, Parser: "7z.list", Limits: limits, ReadOnly: true},
		{ID: ToolTShark, ExecutableName: "tshark", Purpose: "read-only capture inspection handoff", VersionArgs: []string{"--version"}, SupportedVersionPrefixes: []string{"TShark", "tshark"}, AllowUnknownVersion: true, Parser: "tshark.read-only", Limits: limits, ReadOnly: true},
		{ID: ToolPDFInfo, ExecutableName: "pdfinfo", Purpose: "read-only PDF metadata", VersionArgs: []string{"-v"}, SupportedVersionPrefixes: []string{"pdfinfo", "pdftoppm"}, AllowUnknownVersion: true, Parser: "pdfinfo.metadata", Limits: limits, ReadOnly: true},
	}
	result := ToolInventory{specs: make(map[ToolID]ToolSpec, len(specifications))}
	for _, specification := range specifications {
		specification.VersionArgs = append([]string(nil), specification.VersionArgs...)
		specification.SupportedVersionPrefixes = append([]string(nil), specification.SupportedVersionPrefixes...)
		result.specs[specification.ID] = specification
	}
	return result
}

// List returns a deterministic copy of every approved specification.
func (inventory ToolInventory) List() []ToolSpec {
	result := make([]ToolSpec, 0, len(inventory.specs))
	for _, specification := range inventory.specs {
		specification.VersionArgs = append([]string(nil), specification.VersionArgs...)
		specification.SupportedVersionPrefixes = append([]string(nil), specification.SupportedVersionPrefixes...)
		result = append(result, specification)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].ID < result[right].ID })
	return result
}

// Bind validates a trusted absolute executable path for an approved tool.
// Missing tools return MissingDependency and never trigger installation.
func (inventory ToolInventory) Bind(id ToolID, executable string) (BoundTool, error) {
	specification, exists := inventory.specs[id]
	if !exists {
		return BoundTool{}, toolInvalid("tool is not in the approved inventory", nil)
	}
	if executable == "" || !filepath.IsAbs(executable) || len(executable) > maxToolPathBytes || strings.IndexByte(executable, 0) >= 0 || !utf8.ValidString(executable) {
		return BoundTool{}, toolInvalid("tool executable must be a bounded absolute path", nil)
	}
	info, err := os.Stat(executable)
	if err != nil {
		return BoundTool{}, core.NewError(core.MissingDependency, "forensic tool inventory", "optional forensic tool is unavailable", err, false)
	}
	if !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return BoundTool{}, toolInvalid("tool executable is not a regular executable file", nil)
	}
	return BoundTool{Spec: specification, Executable: executable}, nil
}

// ToolRequest is a bounded adapter invocation description. InputPath and
// directories must already be resolved by the owning filesystem/session layer.
type ToolRequest struct {
	ToolID       ToolID
	Executable   string
	InputPath    string
	SourceSHA256 string
	Version      string
	WorkingDir   string
	LogDir       string
	Environment  []string
	Limits       execution.Limits
}

// ToolObservation is bounded, additive evidence from an optional adapter.
type ToolObservation struct {
	ToolID            ToolID                  `json:"tool_id"`
	Method            string                  `json:"method"`
	Version           string                  `json:"version,omitempty"`
	SourceSHA256      string                  `json:"source_sha256,omitempty"`
	Kind              string                  `json:"kind"`
	Name              string                  `json:"name,omitempty"`
	Value             string                  `json:"value,omitempty"`
	Location          string                  `json:"location,omitempty"`
	Confidence        core.Confidence         `json:"confidence"`
	VerificationState core.VerificationStatus `json:"verification_status"`
	Partial           bool                    `json:"partial,omitempty"`
}

// ToolRun is the bounded adapter result. Raw output remains in executor logs.
type ToolRun struct {
	ToolID       ToolID            `json:"tool_id"`
	Version      string            `json:"version,omitempty"`
	Observations []ToolObservation `json:"observations,omitempty"`
	Warnings     []string          `json:"warnings,omitempty"`
	Partial      bool              `json:"partial,omitempty"`
	Execution    execution.Result  `json:"execution"`
}

// ToolRunner is the accepted controlled execution boundary.
type ToolRunner interface {
	Run(context.Context, execution.Request) (execution.Result, error)
}

// ExecutorRunner adapts the accepted executor to ToolRunner.
type ExecutorRunner struct {
	Executor *execution.Executor
}

func (runner ExecutorRunner) Run(ctx context.Context, request execution.Request) (execution.Result, error) {
	if runner.Executor == nil {
		return execution.Result{}, core.NewError(core.Internal, "forensic tool execution", "tool executor is unavailable", nil, false)
	}
	return runner.Executor.Run(ctx, request)
}

// BuildToolRequest validates one adapter request and creates an exact argv
// request for the controlled executor. It performs no process operation.
func (inventory ToolInventory) BuildToolRequest(request ToolRequest) (execution.Request, error) {
	bound, err := inventory.Bind(request.ToolID, request.Executable)
	if err != nil {
		return execution.Request{}, err
	}
	if request.InputPath == "" || !filepath.IsAbs(request.InputPath) || len(request.InputPath) > maxToolPathBytes || strings.IndexByte(request.InputPath, 0) >= 0 || !utf8.ValidString(request.InputPath) {
		return execution.Request{}, toolInvalid("forensic input path must be a bounded absolute path", nil)
	}
	if request.SourceSHA256 != "" && !validToolSHA256(request.SourceSHA256) {
		return execution.Request{}, toolInvalid("source hash is invalid", nil)
	}
	if len(request.Version) > maxToolValueBytes || strings.IndexByte(request.Version, 0) >= 0 || !utf8.ValidString(request.Version) {
		return execution.Request{}, toolInvalid("tool version is invalid", nil)
	}
	if len(request.Environment) > maxToolEnvironment {
		return execution.Request{}, toolInvalid("tool environment exceeds the supported bound", nil)
	}
	if err := validateToolEnvironment(request.Environment); err != nil {
		return execution.Request{}, err
	}
	arguments, err := toolArguments(bound.Spec.ID, request.InputPath)
	if err != nil {
		return execution.Request{}, err
	}
	limits := request.Limits
	if limits.Timeout == 0 && limits.MaxOutputBytes == 0 && limits.TerminationGrace == 0 {
		limits = bound.Spec.Limits
	}
	if !validToolLimits(limits, bound.Spec.Limits) {
		return execution.Request{}, toolInvalid("tool limits are outside the adapter bounds", nil)
	}
	if err := validateToolDirectories(request.WorkingDir, request.LogDir); err != nil {
		return execution.Request{}, err
	}
	return execution.Request{
		Executable: bound.Executable,
		Args:       arguments,
		Env:        append([]string(nil), request.Environment...),
		Dir:        request.WorkingDir,
		LogDir:     request.LogDir,
		Limits:     limits,
	}, nil
}

func validToolSHA256(value string) bool {
	if len(value) != 64 || len(value) > maxToolHashBytes || strings.IndexByte(value, 0) >= 0 || !utf8.ValidString(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateToolEnvironment(environment []string) error {
	seen := make(map[string]struct{}, len(environment))
	for _, entry := range environment {
		if len(entry) > maxToolEnvironmentKey || strings.IndexByte(entry, 0) >= 0 || strings.ContainsAny(entry, "\r\n") || !utf8.ValidString(entry) {
			return toolInvalid("tool environment contains unsafe data", nil)
		}
		name, _, ok := strings.Cut(entry, "=")
		if !ok || name == "" || strings.Contains(name, "=") {
			return toolInvalid("tool environment entries must use NAME=value form", nil)
		}
		if _, exists := seen[name]; exists {
			return toolInvalid("tool environment contains duplicate names", nil)
		}
		seen[name] = struct{}{}
	}
	return nil
}

func validToolLimits(limits, maximum execution.Limits) bool {
	return limits.Timeout > 0 && limits.Timeout <= maximum.Timeout && limits.MaxOutputBytes > 0 && limits.MaxOutputBytes <= maximum.MaxOutputBytes && limits.TerminationGrace > 0 && limits.TerminationGrace <= maximum.TerminationGrace
}

func validateToolDirectories(workingDir, logDir string) error {
	if workingDir == "" || logDir == "" || !filepath.IsAbs(workingDir) || !filepath.IsAbs(logDir) || strings.IndexByte(workingDir, 0) >= 0 || strings.IndexByte(logDir, 0) >= 0 || !utf8.ValidString(workingDir) || !utf8.ValidString(logDir) {
		return toolInvalid("working and log directories must be bounded absolute paths", nil)
	}
	workingInfo, err := os.Stat(workingDir)
	if err != nil || !workingInfo.IsDir() {
		return toolInvalid("working directory is unavailable", err)
	}
	logInfo, err := os.Lstat(logDir)
	if err != nil || !logInfo.IsDir() || logInfo.Mode()&os.ModeSymlink != 0 || logInfo.Mode().Perm()&0077 != 0 {
		return toolInvalid("log directory is unavailable or not private", err)
	}
	return nil
}

// RunTool delegates one approved adapter invocation to the controlled runner.
// It does not interpret a successful exit as a finding.
func (inventory ToolInventory) RunTool(ctx context.Context, runner ToolRunner, request ToolRequest) (ToolRun, error) {
	var result ToolRun
	if runner == nil {
		return result, core.NewError(core.Internal, "forensic tool execution", "tool runner is unavailable", nil, false)
	}
	executionRequest, err := inventory.BuildToolRequest(request)
	if err != nil {
		return result, err
	}
	spec := inventory.specs[request.ToolID]
	version := boundedToolValue(sanitizeToolText(request.Version))
	if version != "" && !toolVersionSupported(spec, version) {
		result.ToolID = request.ToolID
		result.Version = version
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional forensic tool version is unsupported")}
		return result, core.NewError(core.UnsupportedInput, "forensic tool adapter", "optional forensic tool version is unsupported", nil, false)
	}
	if version == "" && !spec.AllowUnknownVersion {
		result.ToolID = request.ToolID
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional forensic tool version is unknown")}
		return result, core.NewError(core.UnsupportedInput, "forensic tool adapter", "optional forensic tool version is unknown", nil, false)
	}
	executionResult, err := runner.Run(ctx, executionRequest)
	result.ToolID = request.ToolID
	result.Version = version
	result.Execution = executionResult
	if err != nil {
		// Optional failure is always partial from the native analyzer's point of
		// view, even when the tool failed before producing any output.
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional forensic tool did not complete")}
		return result, err
	}
	output, err := readToolOutput(request.LogDir, executionResult)
	if err != nil {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional forensic tool output was unavailable")}
		return result, err
	}
	parsed, err := ParseToolOutput(request.ToolID, result.Version, request.SourceSHA256, output)
	if err != nil {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional forensic tool output could not be parsed")}
		result.Observations = parsed.Observations
		return result, err
	}
	result.Observations = parsed.Observations
	result.Partial = parsed.Partial
	if version == "" {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional forensic tool version is unknown")}
	}
	return result, nil
}

func toolVersionSupported(spec ToolSpec, version string) bool {
	for _, prefix := range spec.SupportedVersionPrefixes {
		if strings.HasPrefix(strings.ToLower(version), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}

func readToolOutput(logDir string, result execution.Result) ([]byte, error) {
	if logDir == "" || !filepath.IsAbs(logDir) || strings.IndexByte(logDir, 0) >= 0 || !utf8.ValidString(logDir) {
		return nil, parserError("tool log directory is invalid", nil)
	}
	stdout, stdoutErr := readBoundedToolLog(logDir, result.StdoutLogPath)
	if stdoutErr == nil && len(stdout) > 0 {
		return stdout, nil
	}
	if result.StderrLogPath != "" {
		stderr, stderrErr := readBoundedToolLog(logDir, result.StderrLogPath)
		if stderrErr == nil && len(stderr) > 0 {
			return stderr, nil
		}
		if stdoutErr != nil {
			return nil, stdoutErr
		}
		if stderrErr != nil {
			return nil, stderrErr
		}
	}
	if stdoutErr != nil {
		return nil, stdoutErr
	}
	return stdout, nil
}

func readBoundedToolLog(logDir, relativePath string) ([]byte, error) {
	if relativePath == "" || filepath.IsAbs(relativePath) || strings.IndexByte(relativePath, 0) >= 0 || !utf8.ValidString(relativePath) {
		return nil, parserError("tool log path is invalid", nil)
	}
	clean := filepath.Clean(relativePath)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, parserError("tool log path is invalid", nil)
	}
	path := filepath.Join(logDir, clean)
	file, err := os.Open(path)
	if err != nil {
		return nil, parserError("tool output log is unavailable", err)
	}
	defer file.Close()
	lstat, err := os.Lstat(path)
	if err != nil || lstat.Mode()&os.ModeSymlink != 0 {
		return nil, parserError("tool output log is unavailable", nil)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, parserError("tool output log is unavailable", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxToolParseBytes {
		return nil, parserError("tool output log exceeds the parser bound", nil)
	}
	output, err := io.ReadAll(io.LimitReader(file, maxToolParseBytes+1))
	if err != nil {
		return nil, parserError("tool output log is unavailable", err)
	}
	if len(output) > maxToolParseBytes {
		return nil, parserError("tool output log exceeds the parser bound", nil)
	}
	return output, nil
}

func toolArguments(id ToolID, inputPath string) ([]string, error) {
	arguments := []string(nil)
	switch id {
	case ToolFile:
		arguments = []string{"--brief", "--mime-type", "--", inputPath}
	case ToolStrings:
		arguments = []string{"-n", "4", "--", inputPath}
	case ToolExiftool:
		arguments = []string{"-j", "-S", "--", inputPath}
	case ToolBinwalk:
		arguments = []string{"--signature", "--quiet", "--", inputPath}
	case ToolXXD:
		arguments = []string{"-g", "1", "-l", "4096", "--", inputPath}
	case Tool7Z:
		arguments = []string{"l", "-slt", "-bd", "--", inputPath}
	case ToolTShark:
		arguments = []string{"-r", inputPath}
	case ToolPDFInfo:
		arguments = []string{"--", inputPath}
	default:
		return nil, toolInvalid("tool is not in the approved inventory", nil)
	}
	return arguments, nil
}

func toolInvalid(message string, cause error) error {
	return core.NewError(core.InvalidInput, "forensic tool adapter", boundedToolWarning(message), cause, false)
}

func boundedToolWarning(message string) string {
	if len(message) <= maxToolWarningBytes {
		return message
	}
	return message[:maxToolWarningBytes]
}

func boundedToolValue(value string) string {
	if len(value) <= maxToolValueBytes {
		return value
	}
	return value[:maxToolValueBytes]
}

var _ ToolRunner = ExecutorRunner{}
