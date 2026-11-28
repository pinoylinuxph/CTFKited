package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

type testReferences struct {
	findings  map[core.FindingID]bool
	artifacts map[core.ArtifactID]bool
}

func (references testReferences) ValidateReferences(_ context.Context, sessionID core.SessionID, taskID core.TaskID, findingIDs []core.FindingID, artifactIDs []core.ArtifactID) error {
	if sessionID != "session" || taskID != "task" {
		return core.NewError(core.InvalidInput, "evidence validation", "identity mismatch", nil, false)
	}
	for _, id := range findingIDs {
		if !references.findings[id] {
			return core.NewError(core.InvalidInput, "evidence validation", "finding is not accepted", nil, false)
		}
	}
	for _, id := range artifactIDs {
		if !references.artifacts[id] {
			return core.NewError(core.InvalidInput, "evidence validation", "artifact is not accepted", nil, false)
		}
	}
	return nil
}

func partialResult() core.Result {
	return core.Result{
		Status:     core.StatusPartial,
		FindingIDs: []core.FindingID{"finding-1"},
		Causes:     []*core.Error{core.NewError(core.PartialAnalysis, "optional stage", "optional stage failed", nil, false)},
	}
}

func TestValidateResultAndError(t *testing.T) {
	references := testReferences{findings: map[core.FindingID]bool{"finding-1": true}, artifacts: map[core.ArtifactID]bool{"artifact-1": true}}
	tests := []struct {
		name           string
		result         core.Result
		err            error
		wantStatus     core.Status
		wantErrorKind  core.Kind
		wantValidation bool
	}{
		{name: "completed", result: core.Result{Status: core.StatusCompleted}, wantStatus: core.StatusCompleted},
		{name: "partial", result: partialResult(), err: core.NewError(core.PartialAnalysis, "optional stage", "optional stage failed", nil, false), wantStatus: core.StatusPartial, wantErrorKind: core.PartialAnalysis},
		{name: "failed", result: core.Result{Status: core.StatusFailed}, err: core.NewError(core.Parser, "parse", "input could not be parsed", nil, false), wantStatus: core.StatusFailed, wantErrorKind: core.Parser},
		{name: "cancelled", result: core.Result{Status: core.StatusCancelled}, err: core.NewError(core.Cancelled, "analysis", "analysis was cancelled", context.Canceled, false), wantStatus: core.StatusCancelled, wantErrorKind: core.Cancelled},
		{name: "zero result failure", result: core.Result{}, err: core.NewError(core.Parser, "parse", "input could not be parsed", nil, false), wantStatus: core.StatusFailed, wantErrorKind: core.Parser},
		{name: "success with error", result: core.Result{Status: core.StatusCompleted}, err: errors.New("unexpected failure"), wantValidation: true},
		{name: "partial without evidence", result: core.Result{Status: core.StatusPartial, Causes: []*core.Error{core.NewError(core.PartialAnalysis, "stage", "stage failed", nil, false)}}, wantValidation: true},
		{name: "failed without error", result: core.Result{Status: core.StatusFailed}, wantValidation: true},
		{name: "running status", result: core.Result{Status: core.StatusRunning}, wantValidation: true},
		{name: "unknown finding", result: core.Result{Status: core.StatusCompleted, FindingIDs: []core.FindingID{"missing"}}, wantValidation: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := validateResultAndError(context.Background(), "session", "task", test.result, test.err, references)
			if test.wantValidation {
				if err == nil {
					t.Fatal("validation unexpectedly succeeded")
				}
				return
			}
			if test.wantErrorKind == "" {
				if err != nil {
					t.Fatalf("error = %v, want nil", err)
				}
			} else if err == nil || core.KindOf(err) != test.wantErrorKind {
				t.Fatalf("error = %v, want kind %q", err, test.wantErrorKind)
			}
			if got.Status != test.wantStatus {
				t.Fatalf("status = %q, want %q", got.Status, test.wantStatus)
			}
		})
	}
}

func TestValidateResultDoesNotMutateInput(t *testing.T) {
	references := testReferences{findings: map[core.FindingID]bool{"finding-1": true}}
	result := partialResult()
	originalWarning := result.Warnings
	got, err := validateResultAndError(context.Background(), "session", "task", result, nil, references)
	if err == nil || core.KindOf(err) != core.PartialAnalysis {
		t.Fatalf("error = %v, want partial-analysis cause", err)
	}
	got.FindingIDs[0] = "changed"
	got.Causes[0].Message = "changed"
	if result.FindingIDs[0] == "changed" || result.Causes[0].Message == "changed" || result.Warnings != nil || originalWarning != nil {
		t.Fatal("result validation did not preserve defensive copies")
	}
}

func TestValidateResultRejectsDuplicateAndOversizedData(t *testing.T) {
	references := testReferences{}
	duplicate := core.Result{Status: core.StatusCompleted, FindingIDs: []core.FindingID{"same", "same"}}
	if _, err := validateResultAndError(context.Background(), "session", "task", duplicate, nil, references); err == nil {
		t.Fatal("duplicate IDs were accepted")
	}
	oversized := core.Result{Status: core.StatusCompleted, Warnings: []string{string(make([]byte, maxResultText+1))}}
	if _, err := validateResultAndError(context.Background(), "session", "task", oversized, nil, references); err == nil {
		t.Fatal("oversized warning was accepted")
	}
}
