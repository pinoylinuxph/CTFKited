package tui

import (
	"context"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	terminal "github.com/charmbracelet/x/term"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxRuntimeWidth       = 1000
	maxRuntimeHeight      = 500
	minRuntimeDimension   = 1
	maxRuntimeDiagnostic  = 2048
	defaultRuntimeMessage = "presentation runtime unavailable"
)

var runtimeSensitivePattern = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b(\s*[:=]\s*)([^;\r\n,]+)`)

// OutputMode selects the presentation stream for an operational command.
type OutputMode string

const (
	OutputModeAuto  OutputMode = "auto"
	OutputModeTUI   OutputMode = "tui"
	OutputModePlain OutputMode = "plain"
	OutputModeJSONL OutputMode = "jsonl"
)

// TerminalCapabilities is the side-effect-free result of a terminal probe.
// The runtime treats capability values as untrusted input and validates them
// before selecting an interactive presenter.
type TerminalCapabilities struct {
	InputTTY  bool
	OutputTTY bool
	Terminal  string
	Width     int
	Height    int
	Reason    string
}

// Interactive reports whether the input and output can support the TUI.
// Empty TERM is accepted for PTY-backed environments; TERM=dumb is not.
func (capabilities TerminalCapabilities) Interactive() bool {
	return capabilities.InputTTY && capabilities.OutputTTY && capabilities.Terminal != "dumb" &&
		capabilities.Reason == "" && capabilities.Width >= minRuntimeDimension && capabilities.Width <= maxRuntimeWidth &&
		capabilities.Height >= minRuntimeDimension && capabilities.Height <= maxRuntimeHeight
}

// ProbeTerminal returns bounded terminal capability information without
// changing terminal state. Nil files and failed size probes are unsupported.
func ProbeTerminal(input, output *os.File) TerminalCapabilities {
	capabilities := TerminalCapabilities{Terminal: os.Getenv("TERM")}
	if input == nil || output == nil {
		capabilities.Reason = "terminal input and output are required"
		return capabilities
	}
	capabilities.InputTTY = terminal.IsTerminal(input.Fd())
	capabilities.OutputTTY = terminal.IsTerminal(output.Fd())
	if !capabilities.InputTTY || !capabilities.OutputTTY {
		capabilities.Reason = "stdin and stdout must both be interactive terminals"
		return capabilities
	}
	width, height, err := terminal.GetSize(output.Fd())
	if err != nil {
		capabilities.Reason = "terminal dimensions are unavailable"
		return capabilities
	}
	capabilities.Width, capabilities.Height = clampWindowSize(width, height)
	return capabilities
}

// SelectOutputMode applies the documented explicit and automatic mode rules.
func SelectOutputMode(requested OutputMode, capabilities TerminalCapabilities) (OutputMode, error) {
	switch requested {
	case OutputModeAuto:
		if capabilities.Interactive() {
			return OutputModeTUI, nil
		}
		return OutputModePlain, nil
	case OutputModeTUI:
		if !capabilities.Interactive() {
			return "", core.NewError(core.InvalidInput, "tui preflight", "interactive TUI requires compatible stdin and stdout terminals", nil, false)
		}
		return OutputModeTUI, nil
	case OutputModePlain, OutputModeJSONL:
		return requested, nil
	default:
		return "", core.NewError(core.InvalidInput, "output mode", "unsupported output mode", nil, false)
	}
}

// ClampWindowSize bounds terminal-reported dimensions before they reach a
// model or allocation decision. The minimum keeps essential labels visible.
func ClampWindowSize(width, height int) (int, int) {
	return clampWindowSize(width, height)
}

func clampWindowSize(width, height int) (int, int) {
	if width < minRuntimeDimension {
		width = minRuntimeDimension
	}
	if height < minRuntimeDimension {
		height = minRuntimeDimension
	}
	if width > maxRuntimeWidth {
		width = maxRuntimeWidth
	}
	if height > maxRuntimeHeight {
		height = maxRuntimeHeight
	}
	return width, height
}

// BoundedWindowSize converts untrusted dimensions into a Bubble Tea message.
func BoundedWindowSize(width, height int) tea.WindowSizeMsg {
	width, height = clampWindowSize(width, height)
	return tea.WindowSizeMsg{Width: width, Height: height}
}

// CancelIntent is a presentation request. The engine decides whether and
// when the request changes lifecycle state or terminates owned processes.
type CancelIntent struct {
	Context PanelContext
	Source  string
}

// Program is the small Bubble Tea lifecycle surface owned by Runtime.
type Program interface {
	Run() (tea.Model, error)
	ReleaseTerminal() error
	Send(tea.Msg)
}

// ProgramFactory permits deterministic lifecycle tests while the production
// factory constructs a real Bubble Tea program after successful preflight.
type ProgramFactory func(model tea.Model, options ...tea.ProgramOption) Program

// RuntimeConfig controls mode selection and the terminal lifecycle boundary.
type RuntimeConfig struct {
	Mode        OutputMode
	Input       *os.File
	Output      *os.File
	Diagnostics io.Writer
	// FallbackPlain is invoked only after a TUI run fails and terminal
	// restoration succeeds. The caller owns the plain presenter and must keep
	// this path separate from JSONL stdout.
	FallbackPlain   func() error
	Capabilities    *TerminalCapabilities
	Probe           func(*os.File, *os.File) TerminalCapabilities
	ProgramFactory  ProgramFactory
	Signals         <-chan os.Signal
	RunContext      PanelContext
	DiagnosticLimit int
}

// Runtime owns only interactive presentation lifecycle. It does not own
// analysis state, persistence, policy, subprocesses, or network access.
type Runtime struct {
	config    RuntimeConfig
	selection OutputMode
	prepared  bool

	mu            sync.Mutex
	cancelPending bool
	started       bool
}

// NewRuntime validates configuration that is independent of terminal state.
func NewRuntime(config RuntimeConfig) (*Runtime, error) {
	if config.Mode == "" {
		config.Mode = OutputModeAuto
	}
	if config.DiagnosticLimit == 0 {
		config.DiagnosticLimit = maxRuntimeDiagnostic
	}
	if config.DiagnosticLimit < 128 || config.DiagnosticLimit > maxRuntimeDiagnostic {
		return nil, core.NewError(core.InvalidInput, "tui runtime", "diagnostic limit is outside the supported bounds", nil, false)
	}
	if config.Probe == nil {
		config.Probe = ProbeTerminal
	}
	if config.ProgramFactory == nil {
		config.ProgramFactory = func(model tea.Model, options ...tea.ProgramOption) Program {
			return tea.NewProgram(model, options...)
		}
	}
	return &Runtime{config: config}, nil
}

// Prepare performs capability selection without opening a terminal or
// creating a session. It can be safely retried after a failed preflight.
func (runtime *Runtime) Prepare() (OutputMode, error) {
	if runtime == nil {
		return "", core.NewError(core.Internal, "tui runtime", defaultRuntimeMessage, nil, false)
	}
	capabilities := TerminalCapabilities{}
	if runtime.config.Capabilities != nil {
		capabilities = *runtime.config.Capabilities
	} else {
		capabilities = runtime.config.Probe(runtime.config.Input, runtime.config.Output)
	}
	selection, err := SelectOutputMode(runtime.config.Mode, capabilities)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	runtime.prepared = err == nil
	if err != nil {
		runtime.selection = ""
		return "", err
	}
	runtime.selection = selection
	runtime.cancelPending = false
	return selection, nil
}

// Selection returns the last successful mode selection, or an empty value
// when Prepare has not succeeded.
func (runtime *Runtime) Selection() OutputMode {
	if runtime == nil {
		return ""
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	return runtime.selection
}

// SendResize forwards a bounded resize to a running Bubble Tea program.
func (runtime *Runtime) SendResize(program Program, width, height int) error {
	if runtime == nil || program == nil {
		return core.NewError(core.InvalidInput, "tui resize", "runtime and program are required", nil, false)
	}
	program.Send(BoundedWindowSize(width, height))
	return nil
}

// Run starts the TUI only after successful preflight and restores its terminal
// before returning a runtime or presentation diagnostic. The cancellation
// callback must be quick and must not decide engine lifecycle itself.
func (runtime *Runtime) Run(ctx context.Context, model tea.Model, onCancel func(CancelIntent)) (runErr error) {
	if runtime == nil {
		return core.NewError(core.Internal, "tui runtime", defaultRuntimeMessage, nil, false)
	}
	if ctx == nil || model == nil || onCancel == nil {
		return core.NewError(core.InvalidInput, "tui runtime", "context, model, and cancellation handler are required", nil, false)
	}
	selection, err := runtime.Prepare()
	if err != nil {
		return err
	}
	if selection != OutputModeTUI {
		return core.NewError(core.InvalidInput, "tui runtime", "interactive TUI was not selected", nil, false)
	}
	if runtime.config.Input == nil || runtime.config.Output == nil {
		return core.NewError(core.InvalidInput, "tui runtime", "interactive TUI input and output are required", nil, false)
	}

	program := runtime.config.ProgramFactory(model,
		tea.WithContext(ctx),
		tea.WithInput(runtime.config.Input),
		tea.WithOutput(runtime.config.Output),
		tea.WithAltScreen(),
		tea.WithoutSignalHandler(),
		tea.WithoutCatchPanics(),
		tea.WithFilter(func(_ tea.Model, message tea.Msg) tea.Msg {
			return runtime.filterMessage(onCancel, message)
		}),
	)
	if program == nil {
		return core.NewError(core.Internal, "tui runtime", "interactive TUI program is unavailable", nil, false)
	}

	runtime.mu.Lock()
	runtime.started = true
	runtime.cancelPending = false
	runtime.mu.Unlock()
	stopSignals := runtime.startSignalWatcher(ctx, onCancel)
	defer stopSignals()

	runErr = runProgram(program)
	restoreErr := restoreProgram(program)
	if runErr != nil && restoreErr == nil && runtime.config.FallbackPlain != nil {
		if fallbackErr := runtime.config.FallbackPlain(); fallbackErr != nil {
			runtime.writeDiagnostic(fallbackErr.Error())
		}
	}
	if runErr != nil {
		runtime.writeDiagnostic(runErr.Error())
	}
	if restoreErr != nil {
		runtime.writeDiagnostic(restoreErr.Error())
		if runErr == nil {
			runErr = core.NewError(core.Internal, "tui terminal restoration", "terminal restoration failed", restoreErr, false)
		}
	}
	runtime.mu.Lock()
	runtime.started = false
	runtime.mu.Unlock()
	return runErr
}

func (runtime *Runtime) filterMessage(onCancel func(CancelIntent), message tea.Msg) tea.Msg {
	switch value := message.(type) {
	case tea.KeyMsg:
		if value.Type == tea.KeyCtrlC {
			runtime.requestCancellation(onCancel)
			return nil
		}
	case tea.WindowSizeMsg:
		return BoundedWindowSize(value.Width, value.Height)
	}
	return message
}

func runProgram(program Program) (runErr error) {
	defer func() {
		if recover() != nil {
			runErr = core.NewError(core.Internal, "tui runtime", "interactive TUI failed unexpectedly", nil, false)
		}
	}()
	_, runErr = program.Run()
	return runErr
}

func restoreProgram(program Program) (restoreErr error) {
	defer func() {
		if recover() != nil {
			restoreErr = core.NewError(core.Internal, "tui terminal restoration", "terminal restoration failed", nil, false)
		}
	}()
	return program.ReleaseTerminal()
}

func (runtime *Runtime) startSignalWatcher(ctx context.Context, onCancel func(CancelIntent)) func() {
	stop := make(chan struct{})
	var signals <-chan os.Signal = runtime.config.Signals
	var registered chan os.Signal
	if signals == nil {
		registered = make(chan os.Signal, 4)
		signal.Notify(registered, syscall.SIGINT, syscall.SIGTERM)
		signals = registered
	}
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case sig, ok := <-signals:
				if !ok {
					return
				}
				if sig == syscall.SIGINT || sig == syscall.SIGTERM || sig == os.Interrupt {
					runtime.requestCancellation(onCancel)
				}
			}
		}
	}()
	return func() {
		close(stop)
		if registered != nil {
			signal.Stop(registered)
		}
		wait.Wait()
	}
}

func (runtime *Runtime) requestCancellation(onCancel func(CancelIntent)) {
	runtime.mu.Lock()
	if runtime.cancelPending || !runtime.started {
		runtime.mu.Unlock()
		return
	}
	runtime.cancelPending = true
	runtime.mu.Unlock()
	onCancel(CancelIntent{Context: runtime.config.RunContext, Source: "signal"})
}

func (runtime *Runtime) writeDiagnostic(message string) {
	if runtime == nil || runtime.config.Diagnostics == nil {
		return
	}
	message = sanitizeRuntimeDiagnostic(message, runtime.config.DiagnosticLimit)
	if message == "" {
		message = defaultRuntimeMessage
	}
	_, _ = io.WriteString(runtime.config.Diagnostics, message+"\n")
}

func sanitizeRuntimeDiagnostic(message string, maxBytes int) string {
	message = runtimeSensitivePattern.ReplaceAllString(message, "$1=[REDACTED]")
	message = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == ' ' {
			return r
		}
		if unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, message)
	if !utf8.ValidString(message) {
		message = strings.ToValidUTF8(message, "�")
	}
	if maxBytes < 1 {
		maxBytes = maxRuntimeDiagnostic
	}
	if len(message) <= maxBytes {
		return strings.TrimSpace(message)
	}
	message = limitRuntimeUTF8(message, maxBytes)
	return strings.TrimSpace(message)
}

func limitRuntimeUTF8(value string, maxBytes int) string {
	if maxBytes < 1 {
		return ""
	}
	var builder strings.Builder
	builder.Grow(maxBytes)
	for _, r := range value {
		width := utf8.RuneLen(r)
		if width < 1 || builder.Len()+width > maxBytes {
			break
		}
		builder.WriteRune(r)
	}
	return builder.String()
}
