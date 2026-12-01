package forensic

import (
	"context"
	"strings"
	"testing"

	contract "github.com/pinoylinuxph/ctfkited/internal/analyzer"
	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func validValidationRequest(reference string) contract.ValidationRequest {
	return contract.NewValidationRequest(
		contract.InputDescription{Type: "file", Reference: reference},
		core.ModeSafe,
		contract.LimitDescription{MaxBytes: 1024},
		contract.ConfigurationDescription{SchemaVersion: configurationSchema},
		nil,
	)
}

func TestAnalyzerDeclarationAndValidation(t *testing.T) {
	instance := New()
	if instance.ID() != "forensic" {
		t.Fatalf("ID() = %q, want forensic", instance.ID())
	}
	if instance.Version() != analyzerVersion {
		t.Fatalf("Version() = %q, want %q", instance.Version(), analyzerVersion)
	}
	if err := instance.Validate(validValidationRequest("missing-but-described.bin")); err != nil {
		t.Fatalf("Validate() = %v, want success for a side-effect-free description", err)
	}
	capabilities := instance.Capabilities()
	if err := contract.ValidateCapabilities(capabilities); err != nil {
		t.Fatalf("Capabilities() invalid: %v", err)
	}
	if len(capabilities.RequiredRuntimeCapabilities) != 0 || len(capabilities.OptionalRuntimeCapabilities) != 0 {
		t.Fatalf("Capabilities() declares optional/required runtime dependencies: %#v", capabilities)
	}
}

func TestAnalyzerValidationRejectsUnsafeRequests(t *testing.T) {
	instance := New()
	tests := []struct {
		name   string
		mutate func(*contract.ValidationRequest)
		kind   core.Kind
	}{
		{name: "wrong input type", mutate: func(request *contract.ValidationRequest) { request.Input.Type = "directory" }, kind: core.UnsupportedInput},
		{name: "active mode", mutate: func(request *contract.ValidationRequest) { request.Mode = core.ModeActive }, kind: core.UnsupportedInput},
		{name: "missing reference", mutate: func(request *contract.ValidationRequest) { request.Input.Reference = "" }, kind: core.InvalidInput},
		{name: "nul reference", mutate: func(request *contract.ValidationRequest) { request.Input.Reference = "fixture\x00.bin" }, kind: core.InvalidInput},
		{name: "missing limit", mutate: func(request *contract.ValidationRequest) { request.Limits.MaxBytes = 0 }, kind: core.InvalidInput},
		{name: "negative limit", mutate: func(request *contract.ValidationRequest) { request.Limits.MaxBytes = -1 }, kind: core.InvalidInput},
		{name: "wrong schema", mutate: func(request *contract.ValidationRequest) { request.Configuration.SchemaVersion = "2" }, kind: core.InvalidInput},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validValidationRequest("fixture.bin")
			test.mutate(&request)
			err := instance.Validate(request)
			if err == nil || core.KindOf(err) != test.kind {
				t.Fatalf("Validate() error = %v (kind %s), want kind %s", err, core.KindOf(err), test.kind)
			}
		})
	}
}

func TestAnalyzeReturnsBoundedSummaryMetrics(t *testing.T) {
	path := writeFixture(t, []byte("safe forensic fixture\n"))
	request := contract.NewRequest(
		"session-1", "task-1", "forensic",
		contract.InputDescription{Type: "file", Reference: path},
		core.ModeSafe,
		contract.LimitDescription{MaxBytes: 1024},
		contract.ConfigurationDescription{SchemaVersion: configurationSchema},
	)
	result, err := New().Analyze(context.Background(), request)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if result.Status != core.StatusCompleted || result.Metrics["bytes_inspected"] != int64(len("safe forensic fixture\n")) {
		t.Fatalf("Analyze() result = %#v, want completed bounded metrics", result)
	}
}

func TestAnalyzerConfigurationMapsPatternsAndCandidateLimit(t *testing.T) {
	path := writeFixture(t, []byte("flag{one}\x00flag{two}\n"))
	request := contract.NewRequest(
		"session-1", "task-1", "forensic",
		contract.InputDescription{Type: "file", Reference: path},
		core.ModeSafe,
		contract.LimitDescription{MaxBytes: 1024, MaxItems: 1},
		contract.ConfigurationDescription{
			SchemaVersion:  configurationSchema,
			RedactedFields: []contract.ConfigField{{Name: "flags.patterns", Value: `["flag\\{[^}]+\\}"]`}},
		},
	)
	result, err := New().Analyze(context.Background(), request)
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if result.Status != core.StatusCompleted || result.Metrics["flag_candidates"] != 1 {
		t.Fatalf("Analyze() result = %#v, want one bounded candidate", result)
	}
}

func TestAnalyzerRejectsMalformedPatternConfiguration(t *testing.T) {
	request := validValidationRequest("fixture.bin")
	request.Configuration.RedactedFields = []contract.ConfigField{{Name: "flags.patterns", Value: "["}}
	if err := New().Validate(request); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Validate() error = %v, want invalid pattern configuration", err)
	}
}

func TestAnalyzeDoesNotLeakPathInSafeError(t *testing.T) {
	path := "/definitely/missing/forensic-fixture.bin"
	request := contract.NewRequest(
		"session-1", "task-1", "forensic",
		contract.InputDescription{Type: "file", Reference: path},
		core.ModeSafe,
		contract.LimitDescription{MaxBytes: 1024},
		contract.ConfigurationDescription{SchemaVersion: configurationSchema},
	)
	_, err := New().Analyze(context.Background(), request)
	if err == nil || strings.Contains(err.Error(), path) {
		t.Fatalf("Analyze() error = %v, must be safe and omit raw path", err)
	}
}

func TestAnalyzerTimeoutMapsToFailedResult(t *testing.T) {
	err := core.NewError(core.Timeout, "forensic input inspection", "timed out", context.DeadlineExceeded, true)
	if got := statusForError(err); got != core.StatusFailed {
		t.Fatalf("statusForError(timeout) = %s, want failed", got)
	}
}
