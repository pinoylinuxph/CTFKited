package analyzer

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func validCapabilities() Capabilities {
	return Capabilities{
		AcceptedInputTypes:          []InputType{"file/elf"},
		SupportedModes:              []core.Mode{core.ModeSafe, core.ModeSandbox},
		RequiredRuntimeCapabilities: []RuntimeCapability{"artifact-reader"},
		OptionalRuntimeCapabilities: []RuntimeCapability{"tool-readelf"},
		ConfigSchema:                ConfigSchema{Version: "1.0.0", Hash: "schema-hash"},
	}
}

func TestValidateCapabilitiesRejectsMalformedDeclarations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Capabilities)
	}{
		{name: "missing input", mutate: func(capabilities *Capabilities) { capabilities.AcceptedInputTypes = nil }},
		{name: "duplicate input", mutate: func(capabilities *Capabilities) {
			capabilities.AcceptedInputTypes = []InputType{"file/elf", "file/elf"}
		}},
		{name: "unknown mode", mutate: func(capabilities *Capabilities) { capabilities.SupportedModes = []core.Mode{"unknown"} }},
		{name: "duplicate required capability", mutate: func(capabilities *Capabilities) {
			capabilities.RequiredRuntimeCapabilities = []RuntimeCapability{"reader", "reader"}
		}},
		{name: "required and optional overlap", mutate: func(capabilities *Capabilities) {
			capabilities.OptionalRuntimeCapabilities = []RuntimeCapability{"artifact-reader"}
		}},
		{name: "missing schema version", mutate: func(capabilities *Capabilities) { capabilities.ConfigSchema.Version = "" }},
		{name: "invalid schema version", mutate: func(capabilities *Capabilities) { capabilities.ConfigSchema.Version = "1.0" }},
		{name: "too many input types", mutate: func(capabilities *Capabilities) {
			capabilities.AcceptedInputTypes = make([]InputType, maxDeclarationItems+1)
			for index := range capabilities.AcceptedInputTypes {
				capabilities.AcceptedInputTypes[index] = InputType(fmt.Sprintf("input/%d", index))
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capabilities := validCapabilities()
			test.mutate(&capabilities)
			err := ValidateCapabilities(capabilities)
			if err == nil {
				t.Fatal("ValidateCapabilities() = nil, want error")
			}
			if got := core.KindOf(err); got != core.InvalidInput {
				t.Fatalf("error kind = %q, want %q", got, core.InvalidInput)
			}
		})
	}
}

func TestCapabilitiesValidateRequestChecksSupportAndDependencies(t *testing.T) {
	capabilities := validCapabilities()
	request := NewValidationRequest(
		InputDescription{Type: "file/elf", Reference: "input/elf", SizeBytes: 10},
		core.ModeSafe,
		LimitDescription{MaxBytes: 100, MaxItems: 10, TimeoutSeconds: 5},
		ConfigurationDescription{SchemaVersion: "1.0.0"},
		[]RuntimeCapability{"artifact-reader"},
	)
	if err := capabilities.ValidateRequest(request); err != nil {
		t.Fatalf("ValidateRequest() error = %v", err)
	}

	request.Mode = core.ModeActive
	if got := core.KindOf(capabilities.ValidateRequest(request)); got != core.UnsupportedInput {
		t.Fatalf("unsupported mode error kind = %q, want %q", got, core.UnsupportedInput)
	}
	request.Mode = core.ModeSafe
	request.AvailableCapabilities = nil
	if got := core.KindOf(capabilities.ValidateRequest(request)); got != core.MissingDependency {
		t.Fatalf("missing capability error kind = %q, want %q", got, core.MissingDependency)
	}
}

func TestRequestConstructorsCopyMutableFields(t *testing.T) {
	fields := []ConfigField{{Name: "mode", Value: "safe"}}
	available := []RuntimeCapability{"artifact-reader"}
	configuration := ConfigurationDescription{SchemaVersion: "1.0.0", RedactedFields: fields}
	validation := NewValidationRequest(InputDescription{Type: "file/elf"}, core.ModeSafe, LimitDescription{}, configuration, available)
	request := NewRequest("session", "task", "elf", InputDescription{Type: "file/elf"}, core.ModeSafe, LimitDescription{}, configuration)

	fields[0].Value = "changed"
	available[0] = "changed"
	if validation.Configuration.RedactedFields[0].Value != "safe" {
		t.Fatalf("validation configuration was not copied")
	}
	if validation.AvailableCapabilities[0] != "artifact-reader" {
		t.Fatalf("available capabilities were not copied")
	}
	if request.Configuration.RedactedFields[0].Value != "safe" {
		t.Fatalf("analysis configuration was not copied")
	}
}

func TestAnalyzerContractPropagatesContext(t *testing.T) {
	want := errors.New("analysis failed")
	fake := fakeAnalyzer{capabilities: validCapabilities(), analyze: func(ctx context.Context, request Request) (core.Result, error) {
		if got := ctx.Value(contextKey("request")); got != "value" {
			t.Errorf("context value = %v, want value", got)
		}
		return core.Result{}, want
	}}
	ctx := context.WithValue(context.Background(), contextKey("request"), "value")
	_, err := fake.Analyze(ctx, Request{})
	if !errors.Is(err, want) {
		t.Fatalf("Analyze() error = %v, want %v", err, want)
	}
}

type contextKey string

type fakeAnalyzer struct {
	id           core.AnalyzerID
	version      string
	capabilities Capabilities
	analyze      func(context.Context, Request) (core.Result, error)
}

func (fake fakeAnalyzer) ID() core.AnalyzerID { return fake.id }

func (fake fakeAnalyzer) Version() string { return fake.version }

func (fake fakeAnalyzer) Capabilities() Capabilities { return fake.capabilities }

func (fake fakeAnalyzer) Validate(ValidationRequest) error { return nil }

func (fake fakeAnalyzer) Analyze(ctx context.Context, request Request) (core.Result, error) {
	return fake.analyze(ctx, request)
}
