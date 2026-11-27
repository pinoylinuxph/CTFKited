package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/cli"
	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestRunInvalidCommandUsesSafeStderrAndUsageCode(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if got, want := run([]string{"unknown"}, &stdout, &stderr, cli.BuildInfo{}), 2; got != want {
		t.Errorf("run() code = %d, want %d", got, want)
	}
	if got := stdout.String(); got != "" {
		t.Errorf("run() stdout = %q, want empty", got)
	}
	if got, want := stderr.String(), "ctfkited: invalid command usage\n"; got != want {
		t.Errorf("run() stderr = %q, want %q", got, want)
	}
}

func TestRenderErrorUsesSafeMessage(t *testing.T) {
	var stderr bytes.Buffer
	err := core.NewError(core.Internal, "operation", "internal error", errors.New("secret cause"), false)
	if got, want := renderError(&stderr, err), 1; got != want {
		t.Errorf("renderError() code = %d, want %d", got, want)
	}
	if got, want := stderr.String(), "ctfkited: internal error\n"; got != want {
		t.Errorf("renderError() stderr = %q, want %q", got, want)
	}
}
