//go:build linux

package integration

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	bubbletea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/term"
	"github.com/creack/pty"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
	"github.com/pinoylinuxph/ctfkited/internal/tui"
)

const maxPTYCaptureBytes = 64 * 1024

func TestPresentationPTYRuntimeBoundsResizeAndRestores(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("local PTY unavailable: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	t.Cleanup(func() { _ = slave.Close() })
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 80, Rows: 24}); err != nil {
		t.Skipf("local PTY resize unavailable: %v", err)
	}
	before, err := term.GetState(slave.Fd())
	if err != nil {
		t.Skipf("local PTY state unavailable: %v", err)
	}
	model := &ptyResizeModel{observed: make(chan bubbletea.WindowSizeMsg, 1), initial: make(chan struct{})}
	runtime, err := tui.NewRuntime(tui.RuntimeConfig{Mode: tui.OutputModeTUI, Input: slave, Output: slave})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Run(context.Background(), model, func(tui.CancelIntent) {}); err != nil {
		t.Fatalf("PTY runtime = %v", err)
	}
	select {
	case <-model.initial:
	case <-time.After(time.Second):
		t.Fatal("PTY runtime did not observe its initial resize")
	}
	after, err := term.GetState(slave.Fd())
	if err != nil {
		t.Fatalf("restored PTY state = %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("PTY terminal state was not restored")
	}
	select {
	case size := <-model.observed:
		if size.Width != 1 || size.Height != 500 {
			t.Fatalf("bounded PTY resize = %dx%d, want 1x500", size.Width, size.Height)
		}
	case <-time.After(time.Second):
		t.Fatal("PTY model did not observe bounded resize")
	}
}

// newPTYOutputOnlyRuntime keeps failure-path lifecycle tests on the real PTY
// renderer and terminal-restoration boundary without starting Bubble Tea's
// asynchronous input reader. Ctrl+C/input-reader behavior is covered by the
// dedicated PTY cancellation test above; timeout and panic paths must not race
// an upstream reader shutdown while testing restoration and retry semantics.
func newPTYOutputOnlyRuntime(terminalFile *os.File) (*tui.Runtime, error) {
	return tui.NewRuntime(tui.RuntimeConfig{
		Mode:   tui.OutputModeTUI,
		Input:  terminalFile,
		Output: terminalFile,
		ProgramFactory: func(model bubbletea.Model, options ...bubbletea.ProgramOption) tui.Program {
			options = append(options, bubbletea.WithInput(nil))
			return bubbletea.NewProgram(model, options...)
		},
	})
}

func TestPresentationPTYCtrlCEmitsOneIntentAndRestores(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("local PTY unavailable: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	t.Cleanup(func() { _ = slave.Close() })
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 80, Rows: 24}); err != nil {
		t.Skipf("local PTY resize unavailable: %v", err)
	}
	before, err := term.GetState(slave.Fd())
	if err != nil {
		t.Skipf("local PTY state unavailable: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	model := &ptyCancelModel{started: make(chan struct{}), resized: make(chan struct{})}
	intents := make(chan tui.CancelIntent, 2)
	runtime, err := tui.NewRuntime(tui.RuntimeConfig{Mode: tui.OutputModeTUI, Input: slave, Output: slave})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() {
		runDone <- runtime.Run(ctx, model, func(intent tui.CancelIntent) {
			intents <- intent
			cancel()
		})
	}()
	select {
	case <-model.started:
	case <-time.After(time.Second):
		t.Fatal("PTY runtime did not start")
	}
	select {
	case <-model.resized:
	case <-time.After(time.Second):
		t.Fatal("PTY runtime did not observe its initial resize")
	}
	if _, err := master.Write([]byte{3, 3}); err != nil {
		t.Fatal(err)
	}
	select {
	case intent := <-intents:
		if intent.Source != "signal" {
			t.Fatalf("Ctrl+C intent source = %q, want signal", intent.Source)
		}
	case <-time.After(time.Second):
		t.Fatal("PTY Ctrl+C did not emit cancellation intent")
	}
	select {
	case duplicate := <-intents:
		t.Fatalf("duplicate Ctrl+C intent: %+v", duplicate)
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("PTY runtime did not stop after cancellation")
	}
	after, err := term.GetState(slave.Fd())
	if err != nil {
		t.Fatalf("restored PTY state = %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("PTY terminal state was not restored after Ctrl+C")
	}
}

func TestPresentationPTYProjectionPrecedesTerminalOutcome(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("local PTY unavailable: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	t.Cleanup(func() { _ = slave.Close() })
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 80, Rows: 24}); err != nil {
		t.Skipf("local PTY resize unavailable: %v", err)
	}
	before, err := term.GetState(slave.Fd())
	if err != nil {
		t.Skipf("local PTY state unavailable: %v", err)
	}
	model, err := newPTYProjectionModel()
	if err != nil {
		t.Fatal(err)
	}
	capture := newPTYCapture(master)
	runtime, err := tui.NewRuntime(tui.RuntimeConfig{Mode: tui.OutputModeTUI, Input: slave, Output: slave})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Run(context.Background(), model, func(tui.CancelIntent) {}); err != nil {
		t.Fatalf("PTY projection runtime = %v", err)
	}
	after, err := term.GetState(slave.Fd())
	if err != nil {
		t.Fatalf("restored PTY state = %v", err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("PTY terminal state was not restored after projection")
	}
	_ = slave.Close()
	if !capture.Wait(time.Second) {
		t.Fatal("PTY output capture did not stop")
	}
	if capture.Truncated() {
		t.Fatal("PTY output capture exceeded its bound")
	}
	output := capture.String()
	findingIndex := strings.Index(output, "summary=visible finding")
	metricIndex := strings.Index(output, "metric=processed value=1")
	outcomeIndex := strings.Index(output, "outcome=completed")
	if findingIndex < 0 || metricIndex < 0 || outcomeIndex < 0 || findingIndex > outcomeIndex || metricIndex > outcomeIndex {
		t.Fatalf("PTY projection/output ordering: metric=%d finding=%d outcome=%d output=%q", metricIndex, findingIndex, outcomeIndex, output)
	}
}

func TestPresentationPTYRuntimeFailureAndRetry(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("local PTY unavailable: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	t.Cleanup(func() { _ = slave.Close() })
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 80, Rows: 24}); err != nil {
		t.Skipf("local PTY resize unavailable: %v", err)
	}
	assertRestored := func(before *term.State) {
		after, stateErr := term.GetState(slave.Fd())
		if stateErr != nil {
			t.Fatalf("PTY state after failure path = %v", stateErr)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatal("PTY terminal state was not restored after failure path")
		}
	}
	before, err := term.GetState(slave.Fd())
	if err != nil {
		t.Skipf("local PTY state unavailable: %v", err)
	}
	runtime, err := newPTYOutputOnlyRuntime(slave)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Run(context.Background(), ptyPanicModel{}, func(tui.CancelIntent) {}); err == nil {
		t.Fatal("PTY panic path returned nil error")
	}
	assertRestored(before)

	deadline, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := runtime.Run(deadline, ptyIdleModel{}, func(tui.CancelIntent) {}); err == nil {
		t.Fatal("PTY timeout path returned nil error")
	}
	assertRestored(before)

	if err := runtime.Run(context.Background(), ptyQuitModel{}, func(tui.CancelIntent) {}); err != nil {
		t.Fatalf("PTY retry runtime = %v", err)
	}
	assertRestored(before)

	errorRuntime, err := tui.NewRuntime(tui.RuntimeConfig{
		Mode:           tui.OutputModeTUI,
		Input:          slave,
		Output:         slave,
		ProgramFactory: func(bubbletea.Model, ...bubbletea.ProgramOption) tui.Program { return ptyErrorProgram{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := errorRuntime.Run(context.Background(), ptyQuitModel{}, func(tui.CancelIntent) {}); err == nil {
		t.Fatal("PTY error path returned nil error")
	}
	assertRestored(before)
}

type ptyResizeModel struct {
	observed  chan bubbletea.WindowSizeMsg
	initial   chan struct{}
	requested bool
	once      sync.Once
}

func (model *ptyResizeModel) Init() bubbletea.Cmd {
	// Let the runtime's real initial WindowSizeMsg establish the first phase.
	// Scheduling the synthetic request from Init races with Bubble Tea's
	// asynchronous initial-size probe on slower hosted runners.
	return nil
}

func (model *ptyResizeModel) Update(message bubbletea.Msg) (bubbletea.Model, bubbletea.Cmd) {
	switch message.(type) {
	case bubbletea.WindowSizeMsg:
		if !model.requested {
			model.requested = true
			model.once.Do(func() { close(model.initial) })
			return model, func() bubbletea.Msg { return bubbletea.WindowSizeMsg{Width: -5, Height: 5000} }
		}
		select {
		case model.observed <- message.(bubbletea.WindowSizeMsg):
		default:
		}
		return model, bubbletea.Quit
	}
	return model, nil
}

func (model *ptyResizeModel) View() string { return "pty-ready" }

type ptyCancelModel struct {
	started chan struct{}
	resized chan struct{}
	once    sync.Once
	resize  sync.Once
}

func (model *ptyCancelModel) Init() bubbletea.Cmd {
	model.once.Do(func() { close(model.started) })
	return nil
}

func (model *ptyCancelModel) Update(message bubbletea.Msg) (bubbletea.Model, bubbletea.Cmd) {
	if _, ok := message.(bubbletea.WindowSizeMsg); ok {
		model.resize.Do(func() { close(model.resized) })
	}
	return model, nil
}
func (*ptyCancelModel) View() string { return "pty-cancel" }

type ptyProjectionModel struct {
	summary       *tui.SummaryModel
	finished      bool
	finishPending bool
	initial       chan struct{}
	initialSeen   bool
	initialOnce   sync.Once
}

func newPTYProjectionModel() (*ptyProjectionModel, error) {
	summary, err := tui.NewSummaryModel(tui.SummaryConfig{RefreshInterval: time.Second})
	if err != nil {
		return nil, err
	}
	return &ptyProjectionModel{summary: summary, initial: make(chan struct{})}, nil
}

func (model *ptyProjectionModel) Init() bubbletea.Cmd {
	return func() bubbletea.Msg {
		return tui.EventMsg{Envelope: presentationBoundaryEvent(1, event.TypeMetric, event.Payload{Metric: &event.MetricPayload{Key: "processed", Value: 1}})}
	}
}

func (model *ptyProjectionModel) Update(message bubbletea.Msg) (bubbletea.Model, bubbletea.Cmd) {
	if _, ok := message.(bubbletea.WindowSizeMsg); ok {
		model.initialSeen = true
		model.initialOnce.Do(func() { close(model.initial) })
		if model.finishPending {
			return model, bubbletea.Quit
		}
		return model, nil
	}
	if _, ok := message.(ptyProjectionFinish); ok {
		model.finished = true
		if !model.initialSeen {
			model.finishPending = true
			return model, nil
		}
		return model, bubbletea.Quit
	}
	if eventMessage, ok := message.(tui.EventMsg); ok {
		updated, command := model.summary.Update(eventMessage)
		model.summary = updated.(*tui.SummaryModel)
		switch eventMessage.Envelope.Type {
		case event.TypeMetric:
			return model, func() bubbletea.Msg {
				finding := core.Finding{
					ID:                 "finding-1",
					SessionID:          "presentation-session",
					TaskID:             "presentation-task",
					AnalyzerID:         "presentation-analyzer",
					Type:               "test",
					Summary:            "visible finding",
					Confidence:         core.ConfidenceHigh,
					VerificationStatus: core.VerificationObserved,
					Timestamp:          time.Date(2026, 12, 1, 12, 0, 0, 2, time.UTC),
				}
				return tui.EventMsg{Envelope: presentationBoundaryEvent(2, event.TypeFinding, event.Payload{Finding: &finding})}
			}
		case event.TypeFinding:
			return model, func() bubbletea.Msg { return ptyProjectionFinish{} }
		}
		return model, command
	}
	return model, nil
}

func (model *ptyProjectionModel) View() string {
	view := model.summary.View()
	if model.finished {
		view += "outcome=completed\n"
	}
	return view
}

type ptyProjectionFinish struct{}

type ptyCapture struct {
	mu        sync.Mutex
	data      bytes.Buffer
	truncated bool
	done      chan struct{}
}

func newPTYCapture(file *os.File) *ptyCapture {
	capture := &ptyCapture{done: make(chan struct{})}
	go func() {
		defer close(capture.done)
		buffer := make([]byte, 4096)
		for {
			count, err := file.Read(buffer)
			if count > 0 {
				capture.mu.Lock()
				remaining := maxPTYCaptureBytes - capture.data.Len()
				if remaining > 0 {
					if count > remaining {
						count = remaining
						capture.truncated = true
					}
					_, _ = capture.data.Write(buffer[:count])
				} else {
					capture.truncated = true
				}
				capture.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	return capture
}

func (capture *ptyCapture) Truncated() bool {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.truncated
}

func (capture *ptyCapture) Wait(timeout time.Duration) bool {
	select {
	case <-capture.done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (capture *ptyCapture) String() string {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.data.String()
}

type ptyPanicModel struct{}

func (ptyPanicModel) Init() bubbletea.Cmd { return nil }
func (ptyPanicModel) Update(bubbletea.Msg) (bubbletea.Model, bubbletea.Cmd) {
	return ptyPanicModel{}, nil
}
func (ptyPanicModel) View() string { panic("presentation panic") }

type ptyIdleModel struct{}

func (ptyIdleModel) Init() bubbletea.Cmd { return nil }
func (ptyIdleModel) Update(bubbletea.Msg) (bubbletea.Model, bubbletea.Cmd) {
	return ptyIdleModel{}, nil
}
func (ptyIdleModel) View() string { return "idle" }

type ptyQuitModel struct{}

func (ptyQuitModel) Init() bubbletea.Cmd { return nil }
func (ptyQuitModel) Update(message bubbletea.Msg) (bubbletea.Model, bubbletea.Cmd) {
	if _, ok := message.(bubbletea.WindowSizeMsg); ok {
		return ptyQuitModel{}, bubbletea.Quit
	}
	return ptyQuitModel{}, nil
}
func (ptyQuitModel) View() string { return "retry" }

type ptyErrorProgram struct{}

func (ptyErrorProgram) Run() (bubbletea.Model, error) { return nil, errors.New("pty runtime error") }
func (ptyErrorProgram) ReleaseTerminal() error        { return nil }
func (ptyErrorProgram) Send(bubbletea.Msg)            {}
