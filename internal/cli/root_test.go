package cli

import (
	"bytes"
	"strings"
	"testing"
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
	if got := stderr.String(); got != "" {
		t.Errorf("help stderr = %q, want empty", got)
	}
}
