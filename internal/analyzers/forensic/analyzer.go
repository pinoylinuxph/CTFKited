// Package forensic contains the native, safe-mode forensic input boundary.
// It deliberately performs no persistence, event publication, execution, or
// optional-tool invocation; later units own those integrations.
package forensic

import (
	"context"
	"strings"

	contract "github.com/pinoylinuxph/ctfkited/internal/analyzer"
	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	analyzerVersion     = "0.1.0"
	configurationSchema = "1.0.0"
)

// Analyzer implements the shared analyzer contract for local forensic input
// inspection. Its Analyze method reports only bounded metrics; evidence/event
// publication is owned by later execution and persistence units.
type Analyzer struct{}

// New returns the stateless forensic analyzer.
func New() Analyzer {
	return Analyzer{}
}

// ID returns the stable analyzer identity.
func (Analyzer) ID() core.AnalyzerID {
	return "forensic"
}

// Version returns the analyzer semantic version.
func (Analyzer) Version() string {
	return analyzerVersion
}

// Capabilities describes the safe, local input boundary.
func (Analyzer) Capabilities() contract.Capabilities {
	return contract.Capabilities{
		AcceptedInputTypes: []contract.InputType{"file"},
		SupportedModes:     []core.Mode{core.ModeSafe},
		ConfigSchema:       contract.ConfigSchema{Version: configurationSchema},
	}
}

// Validate performs only side-effect-free analyzer and input-description
// validation. It never opens or hashes the referenced file.
func (a Analyzer) Validate(request contract.ValidationRequest) error {
	if err := a.Capabilities().ValidateRequest(request); err != nil {
		return err
	}
	if request.Limits.MaxBytes <= 0 {
		return core.NewError(core.InvalidInput, "forensic validation", "a positive file-size limit is required", nil, false)
	}
	if request.Input.Reference == "" {
		return core.NewError(core.InvalidInput, "forensic validation", "a file reference is required", nil, false)
	}
	if strings.IndexByte(request.Input.Reference, 0) >= 0 {
		return core.NewError(core.InvalidInput, "forensic validation", "the file reference contains an invalid character", nil, false)
	}
	return nil
}

// Analyze performs a bounded local inspection and returns only summary
// metrics. The detailed Inspection value is available through InspectFile for
// the later event, artifact, and reporting integration units.
func (a Analyzer) Analyze(ctx context.Context, request contract.Request) (core.Result, error) {
	validation := contract.NewValidationRequest(request.Input, request.Mode, request.Limits, request.Configuration, nil)
	if err := a.Validate(validation); err != nil {
		return core.Result{Status: statusForError(err)}, err
	}

	inspection, err := InspectFile(ctx, request.Input.Reference, request.Limits.MaxBytes)
	if err != nil {
		return core.Result{Status: statusForError(err)}, err
	}
	return core.Result{
		Status: core.StatusCompleted,
		Metrics: map[string]int64{
			"bytes_inspected": inspection.SizeBytes,
			"magic_matches":   int64(len(inspection.Magic)),
		},
	}, nil
}

func statusForError(err error) core.Status {
	switch core.KindOf(err) {
	case core.Cancelled:
		return core.StatusCancelled
	default:
		return core.StatusFailed
	}
}

// compile-time contract assertion.
var _ contract.Analyzer = Analyzer{}
