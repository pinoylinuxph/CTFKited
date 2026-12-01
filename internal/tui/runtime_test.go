package tui

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

func TestSelectOutputMode(t *testing.T) {
	cases := []struct {
		name         string
		requested    OutputMode
		capabilities TerminalCapabilities
		want         OutputMode
		wantErr      bool
	}{
		{name: "auto tui", requested: OutputModeAuto, capabilities: TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}, want: OutputModeTUI},
		{name: "auto plain", requested: OutputModeAuto, capabilities: TerminalCapabilities{}, want: OutputModePlain},
		{name: "auto dumb terminal", requested: OutputModeAuto, capabilities: TerminalCapabilities{InputTTY: true, OutputTTY: true, Terminal: "dumb", Width: 80, Height: 24}, want: OutputModePlain},
		{name: "auto failed size probe", requested: OutputModeAuto, capabilities: TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24, Reason: "terminal dimensions are unavailable"}, want: OutputModePlain},
		{name: "explicit plain", requested: OutputModePlain, capabilities: TerminalCapabilities{}, want: OutputModePlain},
		{name: "explicit jsonl", requested: OutputModeJSONL, capabilities: TerminalCapabilities{}, want: OutputModeJSONL},
		{name: "forced tui failure", requested: OutputModeTUI, capabilities: TerminalCapabilities{}, wantErr: true},
		{name: "unknown mode", requested: OutputMode("xml"), capabilities: TerminalCapabilities{}, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := SelectOutputMode(testCase.requested, testCase.capabilities)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("error = %v, want error = %v", err, testCase.wantErr)
			}
			if !testCase.wantErr && got != testCase.want {
				t.Fatalf("mode = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestClampWindowSize(t *testing.T) {
	if width, height := ClampWindowSize(-5, 0); width != 1 || height != 1 {
		t.Fatalf("minimum dimensions = %dx%d, want 1x1", width, height)
	}
	if width, height := ClampWindowSize(maxRuntimeWidth+1, maxRuntimeHeight+1); width != maxRuntimeWidth || height != maxRuntimeHeight {
		t.Fatalf("maximum dimensions = %dx%d, want %dx%d", width, height, maxRuntimeWidth, maxRuntimeHeight)
	}
	message := BoundedWindowSize(0, maxRuntimeHeight+100)
	if message.Width != 1 || message.Height != maxRuntimeHeight {
		t.Fatalf("bounded message = %+v", message)
	}
}

func TestRuntimePrepareCanRetryAndDoesNotRunFactory(t *testing.T) {
	factoryCalls := 0
	capabilities := TerminalCapabilities{}
	runtime, err := NewRuntime(RuntimeConfig{
		Mode:         OutputModeTUI,
		Capabilities: &capabilities,
		ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
			factoryCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Prepare(); err == nil {
		t.Fatal("Prepare succeeded for incompatible terminal")
	}
	if factoryCalls != 0 {
		t.Fatalf("program factory called during preflight: %d", factoryCalls)
	}
	capabilities.InputTTY = true
	capabilities.OutputTTY = true
	capabilities.Width = 80
	capabilities.Height = 24
	if selection, err := runtime.Prepare(); err != nil || selection != OutputModeTUI {
		t.Fatalf("retry selection = %q, err = %v", selection, err)
	}
}

func TestRuntimeRunRestoresAfterSuccessErrorAndPanic(t *testing.T) {
	cases := []struct {
		name    string
		runErr  error
		panics  bool
		wantErr bool
	}{
		{name: "success"},
		{name: "error", runErr: errors.New("run failed"), wantErr: true},
		{name: "panic", panics: true, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			program := &fakeProgram{runErr: testCase.runErr, panics: testCase.panics}
			capabilities := TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}
			input, output := os.Stdin, os.Stdout
			runtime, err := NewRuntime(RuntimeConfig{
				Mode:         OutputModeTUI,
				Input:        input,
				Output:       output,
				Capabilities: &capabilities,
				ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
					return program
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = runtime.Run(context.Background(), testModel{}, func(CancelIntent) {})
			if (err != nil) != testCase.wantErr {
				t.Fatalf("Run error = %v, want error = %v", err, testCase.wantErr)
			}
			if program.releaseCalls != 1 {
				t.Fatalf("ReleaseTerminal calls = %d, want 1", program.releaseCalls)
			}
		})
	}
}

func TestRuntimeSignalCancellationIsIdempotent(t *testing.T) {
	signals := make(chan os.Signal, 4)
	program := &fakeProgram{runBlock: make(chan struct{})}
	capabilities := TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}
	runtime, err := NewRuntime(RuntimeConfig{
		Mode:         OutputModeTUI,
		Input:        os.Stdin,
		Output:       os.Stdout,
		Capabilities: &capabilities,
		Signals:      signals,
		RunContext:   PanelContext{SessionID: "session-1", TaskID: "task-1", AnalyzerID: "analyzer-1"},
		ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
			return program
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	intents := make(chan CancelIntent, 2)
	runDone := make(chan error, 1)
	go func() {
		runDone <- runtime.Run(context.Background(), testModel{}, func(intent CancelIntent) { intents <- intent })
	}()
	select {
	case <-time.After(time.Second):
		t.Fatal("runtime did not start")
	default:
	}
	signals <- syscall.SIGTERM
	signals <- syscall.SIGINT
	select {
	case intent := <-intents:
		if intent.Source != "signal" || intent.Context.SessionID != "session-1" {
			t.Fatalf("unexpected intent: %+v", intent)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation intent not emitted")
	}
	select {
	case duplicate := <-intents:
		t.Fatalf("duplicate cancellation intent: %+v", duplicate)
	case <-time.After(25 * time.Millisecond):
	}
	close(program.runBlock)
	if err := <-runDone; err != nil {
		t.Fatalf("Run error = %v", err)
	}
}

func TestRuntimeFilterHandlesCtrlCAndResize(t *testing.T) {
	capabilities := TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}
	runtime, err := NewRuntime(RuntimeConfig{Mode: OutputModeTUI, Capabilities: &capabilities})
	if err != nil {
		t.Fatal(err)
	}
	runtime.started = true
	intents := make(chan CancelIntent, 1)
	if message := runtime.filterMessage(func(intent CancelIntent) { intents <- intent }, tea.KeyMsg{Type: tea.KeyCtrlC}); message != nil {
		t.Fatalf("Ctrl+C filter returned %T, want nil", message)
	}
	select {
	case intent := <-intents:
		if intent.Source != "signal" {
			t.Fatalf("intent source = %q, want signal", intent.Source)
		}
	default:
		t.Fatal("Ctrl+C did not emit a cancellation intent")
	}
	message := runtime.filterMessage(func(CancelIntent) { t.Fatal("duplicate Ctrl+C intent") }, tea.KeyMsg{Type: tea.KeyCtrlC})
	if message != nil {
		t.Fatalf("duplicate Ctrl+C filter returned %T, want nil", message)
	}
	resize := runtime.filterMessage(nil, tea.WindowSizeMsg{Width: -4, Height: maxRuntimeHeight + 1})
	size, ok := resize.(tea.WindowSizeMsg)
	if !ok || size.Width != 1 || size.Height != maxRuntimeHeight {
		t.Fatalf("filtered resize = %#v", resize)
	}
}

func TestRuntimeRestoresBeforeDiagnostic(t *testing.T) {
	var events []string
	program := &fakeProgram{runErr: errors.New("unsafe\x1b[31m diagnostic")}
	program.onRelease = func() { events = append(events, "restore") }
	capabilities := TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}
	runtime, err := NewRuntime(RuntimeConfig{
		Mode:         OutputModeTUI,
		Input:        os.Stdin,
		Output:       os.Stdout,
		Capabilities: &capabilities,
		Diagnostics:  diagnosticFuncWriter(func(string) { events = append(events, "diagnostic") }),
		ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
			return program
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Run(context.Background(), testModel{}, func(CancelIntent) {}); err == nil {
		t.Fatal("Run succeeded after program error")
	}
	if len(events) != 2 || events[0] != "restore" || events[1] != "diagnostic" {
		t.Fatalf("events = %v, want restore then diagnostic", events)
	}
}

func TestRuntimeFallbackRunsAfterRestore(t *testing.T) {
	var events []string
	program := &fakeProgram{runErr: errors.New("renderer failed")}
	program.onRelease = func() { events = append(events, "restore") }
	capabilities := TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}
	runtime, err := NewRuntime(RuntimeConfig{
		Mode:          OutputModeTUI,
		Input:         os.Stdin,
		Output:        os.Stdout,
		Capabilities:  &capabilities,
		FallbackPlain: func() error { events = append(events, "fallback"); return nil },
		Diagnostics:   diagnosticFuncWriter(func(string) { events = append(events, "diagnostic") }),
		ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
			return program
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Run(context.Background(), testModel{}, func(CancelIntent) {}); err == nil {
		t.Fatal("Run succeeded after renderer failure")
	}
	want := []string{"restore", "fallback", "diagnostic"}
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	for index := range want {
		if events[index] != want[index] {
			t.Fatalf("events = %v, want %v", events, want)
		}
	}
}

func TestRuntimeRestorationFailuresAreReported(t *testing.T) {
	cases := []struct {
		name         string
		releaseErr   error
		releasePanic bool
	}{
		{name: "error", releaseErr: errors.New("restore failed")},
		{name: "panic", releasePanic: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			program := &fakeProgram{releaseErr: testCase.releaseErr, releasePanic: testCase.releasePanic}
			var diagnostics bytes.Buffer
			capabilities := TerminalCapabilities{InputTTY: true, OutputTTY: true, Width: 80, Height: 24}
			runtime, err := NewRuntime(RuntimeConfig{
				Mode:         OutputModeTUI,
				Input:        os.Stdin,
				Output:       os.Stdout,
				Capabilities: &capabilities,
				Diagnostics:  &diagnostics,
				ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
					return program
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := runtime.Run(context.Background(), testModel{}, func(CancelIntent) {}); err == nil {
				t.Fatal("Run succeeded after restoration failure")
			}
			if diagnostics.Len() == 0 {
				t.Fatal("restoration failure produced no diagnostic")
			}
		})
	}
}

func TestRuntimeNonTUIDoesNotConstructProgram(t *testing.T) {
	for _, mode := range []OutputMode{OutputModePlain, OutputModeJSONL} {
		t.Run(string(mode), func(t *testing.T) {
			factoryCalls := 0
			capabilities := TerminalCapabilities{}
			runtime, err := NewRuntime(RuntimeConfig{
				Mode:         mode,
				Capabilities: &capabilities,
				ProgramFactory: func(tea.Model, ...tea.ProgramOption) Program {
					factoryCalls++
					return &fakeProgram{}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := runtime.Run(context.Background(), testModel{}, func(CancelIntent) {}); err == nil {
				t.Fatal("Run unexpectedly selected TUI")
			}
			if factoryCalls != 0 {
				t.Fatalf("factory calls = %d, want 0", factoryCalls)
			}
		})
	}
}

func TestRuntimeSendResize(t *testing.T) {
	program := &fakeProgram{}
	runtime, err := NewRuntime(RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.SendResize(program, -1, maxRuntimeHeight+10); err != nil {
		t.Fatal(err)
	}
	if len(program.messages) != 1 {
		t.Fatalf("messages = %d, want 1", len(program.messages))
	}
	size, ok := program.messages[0].(tea.WindowSizeMsg)
	if !ok || size.Width != 1 || size.Height != maxRuntimeHeight {
		t.Fatalf("resize message = %#v", program.messages[0])
	}
}

func TestSanitizeRuntimeDiagnostic(t *testing.T) {
	message := sanitizeRuntimeDiagnostic("Authorization: Bearer secret\x1b[31m\u202e"+string(make([]byte, 0)), 128)
	if bytes.Contains([]byte(message), []byte("secret")) || bytes.Contains([]byte(message), []byte("\x1b")) {
		t.Fatalf("diagnostic was not sanitized: %q", message)
	}
	long := sanitizeRuntimeDiagnostic(strings.Repeat("x", maxRuntimeDiagnostic+100), maxRuntimeDiagnostic)
	if len(long) > maxRuntimeDiagnostic {
		t.Fatalf("diagnostic length = %d, want <= %d", len(long), maxRuntimeDiagnostic)
	}
	invalid := sanitizeRuntimeDiagnostic(string([]byte{0xff, 'x'}), 128)
	if !utf8.ValidString(invalid) {
		t.Fatalf("diagnostic is invalid UTF-8: %q", invalid)
	}
}

type testModel struct{}

func (testModel) Init() tea.Cmd                       { return nil }
func (testModel) Update(tea.Msg) (tea.Model, tea.Cmd) { return testModel{}, nil }
func (testModel) View() string                        { return "" }

type fakeProgram struct {
	runErr       error
	panics       bool
	runBlock     chan struct{}
	releaseErr   error
	releasePanic bool
	releaseCalls int
	onRelease    func()
	messages     []tea.Msg
}

func (program *fakeProgram) Run() (tea.Model, error) {
	if program.panics {
		panic("test panic")
	}
	if program.runBlock != nil {
		<-program.runBlock
	}
	return testModel{}, program.runErr
}

func (program *fakeProgram) ReleaseTerminal() error {
	program.releaseCalls++
	if program.releasePanic {
		panic("restore panic")
	}
	if program.onRelease != nil {
		program.onRelease()
	}
	return program.releaseErr
}

func (program *fakeProgram) Send(message tea.Msg) {
	program.messages = append(program.messages, message)
}

type diagnosticFuncWriter func(string)

func (writer diagnosticFuncWriter) Write(data []byte) (int, error) {
	writer(string(data))
	return len(data), nil
}
