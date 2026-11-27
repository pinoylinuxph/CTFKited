package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestExecuteVersionCommand(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"version"}, &stdout, &stderr, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatalf("Execute(version) error = %v", err)
	}
	if got, want := stdout.String(), "ctfkited test\n"; got != want {
		t.Errorf("version stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("version stderr = %q, want empty", got)
	}
}

func TestExecuteRootVersionFlag(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"--version"}, &stdout, &stderr, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatalf("Execute(--version) error = %v", err)
	}
	if got, want := stdout.String(), "ctfkited test\n"; got != want {
		t.Errorf("version-flag stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("version-flag stderr = %q, want empty", got)
	}
}

func TestExecuteRootVersionShorthand(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"-v"}, &stdout, &stderr, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatalf("Execute(-v) error = %v", err)
	}
	if got, want := stdout.String(), "ctfkited test\n"; got != want {
		t.Errorf("version-shorthand stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("version-shorthand stderr = %q, want empty", got)
	}
}

func TestExecuteVersionDefaultsToDevel(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"version"}, &stdout, &stderr, BuildInfo{})
	if err != nil {
		t.Fatalf("Execute(version) error = %v", err)
	}
	if got, want := stdout.String(), "ctfkited devel\n"; got != want {
		t.Errorf("default version stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("default version stderr = %q, want empty", got)
	}
}

func TestExecuteRootHelp(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"--help"}, &stdout, &stderr, BuildInfo{})
	if err != nil {
		t.Fatalf("Execute(--help) error = %v", err)
	}
	if got := stdout.String(); !strings.Contains(got, "Usage:") {
		t.Errorf("help stdout = %q, want usage text", got)
	}
	if got := stdout.String(); !strings.Contains(got, "version") {
		t.Errorf("help stdout = %q, want version command", got)
	}
	if got := stdout.String(); !strings.Contains(got, "Help about any command") {
		t.Errorf("help stdout = %q, want built-in help command description", got)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("help stderr = %q, want empty", got)
	}
}

func TestExecuteRootWithoutArgumentsShowsHelp(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute(nil, &stdout, &stderr, BuildInfo{})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if got := stdout.String(); !strings.Contains(got, "Usage:") {
		t.Errorf("root stdout = %q, want usage text", got)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("root stderr = %q, want empty", got)
	}
}

func TestExecuteUnknownCommandReturnsErrorWithoutOutput(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"not-a-command"}, &stdout, &stderr, BuildInfo{})
	if err == nil {
		t.Fatal("Execute(unknown command) error = nil, want non-nil")
	}
	if got, want := core.KindOf(err), core.InvalidInput; got != want {
		t.Errorf("KindOf(unknown command) = %q, want %q", got, want)
	}
	if got := stdout.String(); got != "" {
		t.Errorf("unknown-command stdout = %q, want empty", got)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("unknown-command stderr = %q, want empty", got)
	}
}

func TestExecuteVersionWithArgumentReturnsInvalidInputWithoutOutput(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	err := Execute([]string{"version", "extra"}, &stdout, &stderr, BuildInfo{})
	if err == nil {
		t.Fatal("Execute(version extra) error = nil, want non-nil")
	}
	if got, want := core.KindOf(err), core.InvalidInput; got != want {
		t.Errorf("KindOf(version extra) = %q, want %q", got, want)
	}
	if got := stdout.String(); got != "" {
		t.Errorf("version extra stdout = %q, want empty", got)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("version extra stderr = %q, want empty", got)
	}
}

func TestRootCommandSurface(t *testing.T) {
	root := NewRootCommand(BuildInfo{})
	root.InitDefaultHelpCmd()

	commands := root.Commands()
	if got, want := len(commands), 2; got != want {
		t.Fatalf("root command count = %d, want %d", got, want)
	}
	if got, want := commands[0].Name(), "help"; got != want {
		t.Errorf("first root command = %q, want %q", got, want)
	}
	if got, want := commands[1].Name(), "version"; got != want {
		t.Errorf("second root command = %q, want %q", got, want)
	}
}
