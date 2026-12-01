package tui

import (
	"strings"
	"testing"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func testPanelContext(status core.Status) PanelContext {
	return PanelContext{SessionID: "session-1", TaskID: "task-1", AnalyzerID: "analyzer-1", Status: status}
}

func testFinding(id string) core.Finding {
	return core.Finding{
		ID:                 core.FindingID(id),
		SessionID:          "session-1",
		TaskID:             "task-1",
		AnalyzerID:         "analyzer-1",
		Type:               "indicator",
		Summary:            "possible header issue",
		Detail:             "bounded detail",
		SuggestedAction:    "review the local evidence",
		Confidence:         core.ConfidenceMedium,
		VerificationStatus: core.VerificationUnverified,
		Evidence: []core.EvidenceRef{{
			Kind:      core.EvidenceToolLog,
			Reference: "log-1",
			Method:    "parser",
			Location:  "line 2",
		}},
	}
}

func TestNewPanelModelRejectsInvalidBounds(t *testing.T) {
	config := DefaultPanelConfig()
	config.LogPageBytes = maxPanelLogPageBytes + 1
	if _, err := NewPanelModel(config); err == nil {
		t.Fatal("oversized log page bound was accepted")
	}
	config = DefaultPanelConfig()
	config.FindingsPageSize = 0
	if _, err := NewPanelModel(config); err == nil {
		t.Fatal("zero findings page bound was accepted")
	}
}

func TestPanelModelProjectsPagesAndRequestsDetails(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(PanelContextMsg{Context: context})
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Cursor: "cursor-1", Findings: []core.Finding{testFinding("finding-1")}, HasMore: true})
	if snapshot := model.Snapshot(); len(snapshot.Findings) != 1 || snapshot.Findings[0].VerificationStatus != core.VerificationUnverified {
		t.Fatalf("findings snapshot = %+v", snapshot)
	}
	model.focus = PanelFindings
	requestModel, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if requestModel != model || command == nil {
		t.Fatal("selection did not produce a detail request")
	}
	request, ok := command().(FindingDetailRequestMsg)
	if !ok || request.FindingID != "finding-1" || request.RequestID == 0 {
		t.Fatalf("detail request = %#v", request)
	}
	model.Update(FindingDetailMsg{Context: context, RequestID: request.RequestID, Finding: testFinding("finding-1")})
	if model.Snapshot().Detail == nil || !strings.Contains(model.View(), "possible header issue") {
		t.Fatalf("detail view = %q", model.View())
	}
}

func TestPanelModelBoundsAndSanitizesLogsAndFindings(t *testing.T) {
	config := DefaultPanelConfig()
	config.FindingsPageSize = 1
	config.EvidenceReferences = 1
	config.LogLines = 1
	model, err := NewPanelModel(config)
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	finding := testFinding("finding-1")
	finding.Summary = "Authorization: Bearer secret-value\x1b\u202e"
	finding.Evidence = append(finding.Evidence, core.EvidenceRef{Kind: core.EvidenceToolLog, Reference: "log-2"})
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Findings: []core.Finding{finding}})
	model.Update(LogPageMsg{Context: context, RequestID: 1, Lines: []string{"line\n\x1b[31m" + strings.Repeat("x", maxPanelLogLineBytes)}, HasMore: true})
	model.focus = PanelLogs
	view := model.View()
	if strings.Contains(view, "secret-value") || strings.ContainsAny(view, "\x00\x1b\u202e") || !utf8.ValidString(view) {
		t.Fatalf("unsafe panel view = %q", view)
	}
	if !strings.Contains(view, "logs=older or oversized lines omitted") {
		t.Fatalf("missing log truncation marker: %q", view)
	}
	model.focus = PanelFindings
	_, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if command == nil {
		t.Fatal("finding selection did not request detail")
	}
	request, ok := command().(FindingDetailRequestMsg)
	if !ok {
		t.Fatalf("detail request = %#v", command())
	}
	model.Update(FindingDetailMsg{Context: context, RequestID: request.RequestID, Finding: finding})
	if model.Focus() != PanelDetail || !strings.Contains(model.View(), "evidence=additional references omitted") {
		t.Fatalf("missing evidence truncation marker: %q", model.View())
	}
}

func TestPanelModelRejectsStaleAndMismatchedPages(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(FindingsPageMsg{Context: context, RequestID: 2, Findings: []core.Finding{testFinding("finding-2")}})
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Findings: []core.Finding{testFinding("finding-old")}})
	if model.Snapshot().Findings[0].ID != "finding-2" {
		t.Fatalf("stale page replaced current page: %+v", model.Snapshot())
	}
	other := context
	other.SessionID = "other"
	model.Update(LogPageMsg{Context: other, RequestID: 1, Lines: []string{"wrong"}})
	if len(model.Snapshot().Logs) != 0 || model.Snapshot().LastError == "" {
		t.Fatalf("mismatched page state = %+v", model.Snapshot())
	}
}

func TestPanelModelNavigationAndCancellationIntent(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(PanelContextMsg{Context: context})
	model.Update(tea.KeyMsg{Type: tea.KeyTab})
	if model.Focus() != PanelFindings {
		t.Fatalf("focus after tab = %s", model.Focus())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if model.Focus() != PanelHelp || !strings.Contains(model.View(), "help") {
		t.Fatalf("help state = %s view=%q", model.Focus(), model.View())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyEscape})
	// Escape closes only the confirmation; help remains available through '?'.
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if !model.Snapshot().CancelPending {
		t.Fatal("cancellation confirmation was not opened")
	}
	_, command := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if command == nil {
		t.Fatal("confirmation did not emit cancellation intent")
	}
	if _, ok := command().(CancelRequestMsg); !ok {
		t.Fatalf("intent = %#v", command())
	}
	_, duplicate := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if duplicate != nil {
		t.Fatal("duplicate cancellation emitted a second intent")
	}
	model.ApplyStatus(testPanelContext(core.StatusCancelled))
	if model.Snapshot().Status != core.StatusCancelled || model.Snapshot().CancelPending {
		t.Fatalf("terminal cancellation state = %+v", model.Snapshot())
	}
}

func TestPanelModelKeepsTerminalOutcomeAndQuitIntent(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	model.Update(PanelContextMsg{Context: testPanelContext(core.StatusCompleted)})
	if _, command := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}}); command == nil {
		t.Fatal("terminal q did not emit quit intent")
	} else if _, ok := command().(QuitIntentMsg); !ok {
		t.Fatalf("terminal intent = %#v", command())
	}
	model.Update(PanelContextMsg{Context: testPanelContext(core.StatusCompleted)})
	if model.Snapshot().Status != core.StatusCompleted {
		t.Fatal("terminal status changed")
	}
}

func TestPanelModelRejectsTerminalRegressionAndPreservesState(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	completed := testPanelContext(core.StatusCompleted)
	model.Update(PanelContextMsg{Context: completed})
	model.Update(PanelContextMsg{Context: testPanelContext(core.StatusRunning)})
	if snapshot := model.Snapshot(); snapshot.Status != core.StatusCompleted || snapshot.LastError == "" {
		t.Fatalf("terminal regression was accepted: %+v", snapshot)
	}
}

func TestPanelModelRejectsTaskMismatchInvalidUTF8AndDuplicateCursor(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Cursor: "cursor-1", Findings: []core.Finding{testFinding("finding-1")}})
	baseline := model.Snapshot()
	wrongTask := testFinding("wrong-task")
	wrongTask.TaskID = "other-task"
	model.Update(FindingsPageMsg{Context: context, RequestID: 2, Cursor: "cursor-2", Findings: []core.Finding{wrongTask}})
	if model.Snapshot().Findings[0].ID != baseline.Findings[0].ID {
		t.Fatal("task-mismatched finding replaced the valid page")
	}
	invalid := testFinding("invalid")
	invalid.Summary = string([]byte{0xff})
	model.Update(FindingsPageMsg{Context: context, RequestID: 2, Cursor: "cursor-1", Findings: []core.Finding{invalid}})
	if model.Snapshot().Findings[0].ID != baseline.Findings[0].ID {
		t.Fatal("invalid UTF-8 finding replaced the valid page")
	}
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Cursor: "different", Findings: []core.Finding{testFinding("stale")}})
	if model.Snapshot().Findings[0].ID != baseline.Findings[0].ID {
		t.Fatal("same-ID different-cursor page replaced the valid page")
	}
}

func TestPanelModelNavigationHelpAndCancellationRecovery(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(PanelContextMsg{Context: context})
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Cursor: "cursor-1", Findings: []core.Finding{testFinding("finding-1")}, HasMore: true})
	model.focus = PanelFindings
	if _, command := model.Update(tea.KeyMsg{Type: tea.KeyPgDown}); command == nil {
		t.Fatal("page-down did not request the next findings page")
	}
	model.focus = PanelHelp
	model.Update(tea.WindowSizeMsg{Width: 20, Height: 4})
	view := model.View()
	for _, label := range []string{"shift+tab", "pgup", "pgdn", "home", "end", "enter", "n/esc"} {
		if !strings.Contains(view, label) {
			t.Fatalf("help omitted %q: %q", label, view)
		}
	}
	if strings.ContainsAny(view, "\x1b\x00") {
		t.Fatalf("help contains terminal control bytes: %q", view)
	}
	model.focus = PanelSummary
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	model.Update(PanelErrorMsg{Context: context, Message: "request failed"})
	if model.Snapshot().CancelPending {
		t.Fatal("failed cancellation request remained permanently pending")
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if !model.Snapshot().CancelPending {
		t.Fatal("cancellation could not be retried")
	}
}

func TestPanelModelNavigationMatrixAndPagination(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Cursor: "findings-1", Findings: []core.Finding{testFinding("finding-1"), testFinding("finding-2")}, HasMore: true})
	model.focus = PanelFindings
	model.Update(tea.KeyMsg{Type: tea.KeyDown})
	if model.Snapshot().SelectedFinding != 1 {
		t.Fatalf("down did not move selection: %+v", model.Snapshot())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'k'}})
	if model.Snapshot().SelectedFinding != 0 {
		t.Fatalf("k did not move selection: %+v", model.Snapshot())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	model.Update(tea.KeyMsg{Type: tea.KeyHome})
	if model.Snapshot().SelectedFinding != 0 {
		t.Fatalf("home did not select first finding: %+v", model.Snapshot())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyEnd})
	if model.Snapshot().SelectedFinding != 1 {
		t.Fatalf("end did not select last finding: %+v", model.Snapshot())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	if model.Focus() != PanelSummary {
		t.Fatalf("shift-tab did not move to the previous panel: %s", model.Focus())
	}
	model.Update(tea.KeyMsg{Type: tea.KeyTab})
	model.focus = PanelFindings
	_, command := model.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	if command == nil {
		t.Fatal("page-down did not request the findings page")
	}
	findingsRequest, ok := command().(FindingsPageRequestMsg)
	if !ok || findingsRequest.Cursor != "findings-1" || findingsRequest.Direction != PageForward {
		t.Fatalf("findings request = %#v", command())
	}
	model.Update(FindingsPageMsg{Context: context, RequestID: findingsRequest.RequestID, Cursor: "findings-2", Findings: []core.Finding{testFinding("finding-3"), testFinding("finding-4")}, HasMore: true})
	if got := model.Snapshot().Findings[0].ID; got != "finding-3" {
		t.Fatalf("next findings page was rejected: %s", got)
	}
	_, command = model.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	if command == nil {
		t.Fatal("page-up did not request the previous findings page")
	}
	findingsBack, ok := command().(FindingsPageRequestMsg)
	if !ok || findingsBack.Cursor != "findings-1" || findingsBack.Direction != PageBackward {
		t.Fatalf("findings page-up request = %#v", command())
	}
	model.Update(FindingsPageMsg{Context: context, RequestID: findingsBack.RequestID, Cursor: "findings-1", Findings: []core.Finding{testFinding("finding-1"), testFinding("finding-2")}, HasMore: true})

	model.Update(LogPageMsg{Context: context, RequestID: 10, Cursor: "logs-1", Lines: []string{"first", "second"}, HasMore: true})
	model.focus = PanelLogs
	_, command = model.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	if command == nil {
		t.Fatal("page-down did not request the log page")
	}
	logRequest, ok := command().(LogPageRequestMsg)
	if !ok || logRequest.Cursor != "logs-1" || logRequest.Direction != PageForward {
		t.Fatalf("log request = %#v", command())
	}
	model.Update(LogPageMsg{Context: context, RequestID: logRequest.RequestID, Cursor: "logs-2", Lines: []string{"next"}, HasMore: true})
	if got := model.Snapshot().Logs[0]; got != "next" {
		t.Fatalf("next log page was rejected: %q", got)
	}
	_, command = model.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	if command == nil {
		t.Fatal("page-up did not request the previous log page")
	}
	logBack, ok := command().(LogPageRequestMsg)
	if !ok || logBack.Cursor != "logs-1" || logBack.Direction != PageBackward {
		t.Fatalf("log page-up request = %#v", command())
	}
	model.Update(LogPageMsg{Context: context, RequestID: logBack.RequestID, Cursor: "logs-1", Lines: []string{"first", "second"}, HasMore: true})
}

func TestPanelModelRejectsMalformedInputsWithoutReplacingState(t *testing.T) {
	config := DefaultPanelConfig()
	config.FindingsPageSize = 1
	model, err := NewPanelModel(config)
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(FindingsPageMsg{Context: context, RequestID: 1, Cursor: "cursor-1", Findings: []core.Finding{testFinding("finding-1")}})
	model.focus = PanelFindings
	_, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	request := command().(FindingDetailRequestMsg)
	model.Update(FindingDetailMsg{Context: context, RequestID: request.RequestID, Finding: testFinding("finding-1")})
	model.Update(LogPageMsg{Context: context, RequestID: 1, Cursor: "log-1", Lines: []string{"valid"}})
	baseline := model.Snapshot()

	invalidContext := context
	invalidContext.SessionID = ""
	model.Update(FindingsPageMsg{Context: invalidContext, RequestID: 2, Cursor: "cursor-2", Findings: []core.Finding{testFinding("bad-context")}})
	if model.Snapshot().Findings[0].ID != baseline.Findings[0].ID {
		t.Fatal("invalid context replaced findings")
	}
	model.Update(FindingsPageMsg{Context: context, RequestID: 2, Cursor: strings.Repeat("c", config.CursorBytes+1), Findings: []core.Finding{testFinding("bad-cursor")}})
	if model.Snapshot().Findings[0].ID != baseline.Findings[0].ID {
		t.Fatal("oversized cursor replaced findings")
	}
	model.Update(FindingsPageMsg{Context: context, RequestID: 2, Cursor: "cursor-2", Findings: []core.Finding{testFinding("one"), testFinding("two")}})
	if model.Snapshot().Findings[0].ID != baseline.Findings[0].ID {
		t.Fatal("oversized page replaced findings")
	}
	oversizedDetail := testFinding("finding-1")
	oversizedDetail.Detail = strings.Repeat("d", config.DetailBytes+1)
	model.Update(FindingDetailMsg{Context: context, RequestID: request.RequestID, Finding: oversizedDetail})
	if model.Snapshot().Detail == nil || model.Snapshot().Detail.ID != baseline.Detail.ID {
		t.Fatal("oversized detail replaced valid detail")
	}
	invalidEvidence := testFinding("finding-1")
	invalidEvidence.Evidence[0].Kind = "unknown"
	model.Update(FindingDetailMsg{Context: context, RequestID: request.RequestID, Finding: invalidEvidence})
	if model.Snapshot().Detail == nil || model.Snapshot().Detail.ID != baseline.Detail.ID {
		t.Fatal("invalid evidence replaced valid detail")
	}
	combinedOversized := testFinding("finding-1")
	combinedOversized.Detail = strings.Repeat("d", config.DetailBytes/2)
	combinedOversized.SuggestedAction = strings.Repeat("a", config.DetailBytes/2)
	combinedOversized.Evidence[0].Reference = "r"
	model.Update(FindingDetailMsg{Context: context, RequestID: request.RequestID, Finding: combinedOversized})
	if model.Snapshot().Detail == nil || model.Snapshot().Detail.ID != baseline.Detail.ID {
		t.Fatal("combined oversized detail replaced valid detail")
	}
	model.Update(LogPageMsg{Context: context, RequestID: 2, Cursor: "log-2", Lines: []string{"replacement"}})
	if model.Snapshot().Logs[0] != "replacement" {
		t.Fatal("valid log page was unexpectedly rejected")
	}
	logBaseline := model.Snapshot()
	model.Update(LogPageMsg{Context: context, RequestID: 3, Cursor: strings.Repeat("l", config.CursorBytes+1), Lines: []string{"bad"}})
	if model.Snapshot().Logs[0] != logBaseline.Logs[0] {
		t.Fatal("oversized log cursor replaced valid log page")
	}
}

func TestPanelModelCancellationRejectionAndTerminalRecovery(t *testing.T) {
	model, err := NewPanelModel(DefaultPanelConfig())
	if err != nil {
		t.Fatal(err)
	}
	context := testPanelContext(core.StatusRunning)
	model.Update(PanelContextMsg{Context: context})
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	model.Update(tea.KeyMsg{Type: tea.KeyEscape})
	if model.Snapshot().CancelPending {
		t.Fatal("escape did not reject active-work cancellation")
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if model.Snapshot().CancelPending {
		t.Fatal("n did not reject cancellation")
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	_, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if command == nil {
		t.Fatal("enter did not confirm cancellation")
	}
	model.ApplyStatus(testPanelContext(core.StatusCompleted))
	if snapshot := model.Snapshot(); snapshot.Status != core.StatusCompleted || snapshot.CancelPending {
		t.Fatalf("terminal recovery state = %+v", snapshot)
	}
	model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if model.Snapshot().CancelPending {
		t.Fatal("terminal state reopened cancellation")
	}
}
