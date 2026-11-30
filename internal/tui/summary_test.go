package tui

import (
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

func TestNewSummaryModelRejectsInvalidBounds(t *testing.T) {
	config := DefaultSummaryConfig()
	config.RefreshInterval = minRefreshInterval / 2
	if _, err := NewSummaryModel(config); err == nil {
		t.Fatal("short refresh interval was accepted")
	}
	config = DefaultSummaryConfig()
	config.MaxRecentFindings = maxRecentFindings + 1
	if _, err := NewSummaryModel(config); err == nil {
		t.Fatal("oversized finding history was accepted")
	}
	config = DefaultSummaryConfig()
	config.MaxMetrics = defaultMaxMetrics + 1
	if _, err := NewSummaryModel(config); err == nil {
		t.Fatal("oversized metric limit was accepted")
	}
}

func TestSummaryModelProjectsEventsAndMeasuredProgress(t *testing.T) {
	model, err := NewSummaryModel(DefaultSummaryConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyContext(SummaryContext{Application: "CTFKited", Mode: core.ModeSafe, CurrentTarget: "input.bin", CurrentArtifact: "artifact.bin"}); err != nil {
		t.Fatal(err)
	}
	for _, envelope := range []event.Envelope{
		summaryEvent(1, event.TypeStarted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusRunning}}),
		summaryEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "scan", Completed: 3, Total: 4, ElapsedMillis: 250}}),
		summaryEvent(3, event.TypeMetric, event.Payload{Metric: &event.MetricPayload{Key: "files", Value: 9, Unit: "count"}}),
		summaryEvent(4, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "optional", Message: "warning"}}),
		summaryEvent(5, event.TypeError, event.Payload{Error: &event.ErrorPayload{Kind: core.Parser, Message: "error"}}),
		summaryEvent(6, event.TypeArtifact, event.Payload{Artifact: &core.Artifact{ID: "artifact-1", SessionID: "session-1", TaskID: "task-1", RelativePath: "artifact.bin"}}),
		summaryEvent(7, event.TypeFinding, event.Payload{Finding: &core.Finding{ID: "finding-1", SessionID: "session-1", AnalyzerID: "analyzer-1", Type: "indicator", Summary: "finding"}}),
		summaryEvent(8, event.TypeHeartbeat, event.Payload{Heartbeat: &event.HeartbeatPayload{Stage: "scan", ElapsedMillis: 300}}),
	} {
		if err := model.ApplyEvent(envelope); err != nil {
			t.Fatalf("ApplyEvent(%s): %v", envelope.Type, err)
		}
	}
	snapshot := model.Snapshot()
	if snapshot.Status != core.StatusRunning || snapshot.Stage != "scan" || snapshot.ElapsedMillis != 300 || snapshot.ProgressCompleted != 3 || snapshot.ProgressTotal != 4 {
		t.Fatalf("snapshot progress = %+v", snapshot)
	}
	if snapshot.FindingCount != 1 || snapshot.WarningCount != 1 || snapshot.ErrorCount != 1 || snapshot.ArtifactCount != 1 || snapshot.Metrics["files"] != 9 {
		t.Fatalf("snapshot counts = %+v", snapshot)
	}
	if snapshot.Mode != core.ModeSafe || snapshot.CurrentTarget != "input.bin" || snapshot.CurrentArtifact != "artifact.bin" {
		t.Fatalf("summary context = %+v", snapshot)
	}
	view := model.View()
	if !strings.Contains(view, "progress=3/4 (75%)") || !strings.Contains(view, "mode=safe target=input.bin artifact=artifact.bin") || strings.Contains(view, "WARNING") || strings.ContainsAny(view, "\x00\x1b") {
		t.Fatalf("summary view = %q", view)
	}
}

func TestSummaryModelCoalescesRefreshAndOpenEndedProgress(t *testing.T) {
	model, err := NewSummaryModel(DefaultSummaryConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "first", Completed: 1}})); err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "latest", Completed: 7}})); err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(3, event.TypeMetric, event.Payload{Metric: &event.MetricPayload{Key: "files", Value: 7}})); err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(4, event.TypeHeartbeat, event.Payload{Heartbeat: &event.HeartbeatPayload{Stage: "latest-heartbeat", ElapsedMillis: 7}})); err != nil {
		t.Fatal(err)
	}
	if !model.PendingRefresh() || model.Snapshot().ProgressCompleted != 7 || model.Snapshot().Metrics["files"] != 7 || model.Snapshot().Stage != "latest-heartbeat" {
		t.Fatalf("coalesced state = %+v", model.Snapshot())
	}
	updated, command := model.Update(RefreshMsg{At: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)})
	if updated != model || command == nil || model.PendingRefresh() || model.Snapshot().RefreshCount != 1 {
		t.Fatalf("refresh state = %+v command=%v", model.Snapshot(), command)
	}
	if strings.Contains(model.View(), "%") {
		t.Fatalf("open-ended progress fabricated a percentage: %q", model.View())
	}
}

func TestSummaryModelBoundsFindingsAndMetrics(t *testing.T) {
	config := DefaultSummaryConfig()
	config.MaxRecentFindings = 2
	config.MaxMetrics = 2
	model, err := NewSummaryModel(config)
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 3; sequence++ {
		finding := &core.Finding{ID: core.FindingID("finding-" + string(rune('0'+sequence))), SessionID: "session-1", AnalyzerID: "analyzer-1", Type: "indicator", Summary: "finding"}
		if err := model.ApplyEvent(summaryEvent(sequence, event.TypeFinding, event.Payload{Finding: finding})); err != nil {
			t.Fatal(err)
		}
	}
	for sequence := uint64(4); sequence <= 6; sequence++ {
		if err := model.ApplyEvent(summaryEvent(sequence, event.TypeMetric, event.Payload{Metric: &event.MetricPayload{Key: "metric-" + string(rune('0'+sequence)), Value: int64(sequence)}})); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := model.Snapshot()
	if snapshot.FindingCount != 3 || len(snapshot.RecentFindings) != 2 || !snapshot.FindingsTruncated || len(snapshot.Metrics) != 2 {
		t.Fatalf("bounded snapshot = %+v", snapshot)
	}
	if !strings.Contains(model.View(), "history=older findings omitted") || len(model.View()) > maxSummaryBytes || !utf8.ValidString(model.View()) {
		t.Fatalf("bounded view = %q", model.View())
	}
}

func TestSummaryModelRejectsInvalidAndHostileEvents(t *testing.T) {
	model, err := NewSummaryModel(DefaultSummaryConfig())
	if err != nil {
		t.Fatal(err)
	}
	invalid := summaryEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "stage"}})
	invalid.SchemaVersion = 2
	if err := model.ApplyEvent(invalid); err == nil {
		t.Fatal("unsupported event was accepted")
	}
	hostile := summaryEvent(1, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: "line\n\x1b[31m\u202e"}})
	if err := model.ApplyEvent(hostile); err != nil {
		t.Fatal(err)
	}
	view := model.View()
	if strings.ContainsAny(view, "\x00\x1b\u202e") || strings.Contains(view, "line\n") {
		t.Fatalf("hostile summary view = %q", view)
	}
	secret := summaryEvent(2, event.TypeFinding, event.Payload{Finding: &core.Finding{ID: "finding-secret", SessionID: "session-1", AnalyzerID: "analyzer-1", Type: "indicator", Summary: "Authorization: Bearer secret-value"}})
	if err := model.ApplyEvent(secret); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(model.View(), "secret-value") {
		t.Fatalf("summary leaked secret: %q", model.View())
	}
	invalidUTF8 := summaryEvent(3, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: string([]byte{0xff})}})
	if err := model.ApplyEvent(invalidUTF8); err == nil {
		t.Fatal("invalid UTF-8 event was accepted")
	}
	oversized := summaryEvent(3, event.TypeWarning, event.Payload{Warning: &event.WarningPayload{Code: "code", Message: strings.Repeat("x", 4097)}})
	if err := model.ApplyEvent(oversized); err == nil {
		t.Fatal("oversized event was accepted")
	}
}

func TestSummaryModelKeepsTerminalOutcomeStable(t *testing.T) {
	model, err := NewSummaryModel(DefaultSummaryConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(1, event.TypeCompleted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusPartial}})); err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "late", Completed: 99}})); err == nil {
		t.Fatal("event after terminal outcome was accepted")
	}
	if model.Snapshot().Status != core.StatusPartial || !strings.Contains(model.View(), "state=partial") {
		t.Fatalf("terminal state changed: %+v", model.Snapshot())
	}
}

func TestSummaryModelSupportsAllTerminalVariants(t *testing.T) {
	variants := []struct {
		eventType event.Type
		status    core.Status
		payload   *event.ErrorPayload
	}{
		{event.TypeCompleted, core.StatusCompleted, nil},
		{event.TypeCompleted, core.StatusPartial, nil},
		{event.TypeFailed, core.StatusFailed, &event.ErrorPayload{Kind: core.Internal, Message: "failed"}},
		{event.TypeCancelled, core.StatusCancelled, nil},
	}
	for index, variant := range variants {
		model, err := NewSummaryModel(DefaultSummaryConfig())
		if err != nil {
			t.Fatal(err)
		}
		if err := model.ApplyEvent(summaryEvent(uint64(index+1), variant.eventType, event.Payload{Lifecycle: &event.LifecyclePayload{Status: variant.status, Error: variant.payload}})); err != nil {
			t.Fatalf("%s: %v", variant.eventType, err)
		}
		if model.Snapshot().Status != variant.status || !strings.Contains(model.View(), "state="+string(variant.status)) {
			t.Fatalf("%s snapshot = %+v", variant.eventType, model.Snapshot())
		}
	}
}

func TestSummaryModelRejectsIdentityAndSequenceRegressions(t *testing.T) {
	model, err := NewSummaryModel(DefaultSummaryConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(2, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "stage"}})); err != nil {
		t.Fatal(err)
	}
	if err := model.ApplyEvent(summaryEvent(1, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "stale"}})); err == nil {
		t.Fatal("sequence regression was accepted")
	}
	identity := summaryEvent(3, event.TypeProgress, event.Payload{Progress: &event.ProgressPayload{Stage: "other"}})
	identity.SessionID = "other-session"
	if err := model.ApplyEvent(identity); err == nil {
		t.Fatal("identity mismatch was accepted")
	}
}

func TestSummaryModelRetainsOverflowMetricsDeterministically(t *testing.T) {
	config := DefaultSummaryConfig()
	config.MaxMetrics = 2
	metrics := map[string]int64{"metric-c": 3, "metric-a": 1, "metric-b": 2}
	newModel := func() *SummaryModel {
		model, err := NewSummaryModel(config)
		if err != nil {
			t.Fatal(err)
		}
		envelope := summaryEvent(1, event.TypeCompleted, event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCompleted, Result: &event.ResultSummary{Status: core.StatusCompleted, Metrics: metrics}}})
		if err := model.ApplyEvent(envelope); err != nil {
			t.Fatal(err)
		}
		return model
	}
	first, second := newModel(), newModel()
	if !reflect.DeepEqual(first.Snapshot().Metrics, second.Snapshot().Metrics) || len(first.Snapshot().Metrics) != 2 {
		t.Fatalf("metric retention is not deterministic: first=%v second=%v", first.Snapshot().Metrics, second.Snapshot().Metrics)
	}
}

func TestSummaryModelImplementsTeaModel(t *testing.T) {
	model, err := NewSummaryModel(DefaultSummaryConfig())
	if err != nil {
		t.Fatal(err)
	}
	var _ tea.Model = model
	if model.Init() == nil {
		t.Fatal("summary model did not schedule a refresh")
	}
}

func summaryEvent(sequence uint64, eventType event.Type, payload event.Payload) event.Envelope {
	return event.Envelope{
		SchemaVersion: event.SchemaVersion,
		Sequence:      sequence,
		Type:          eventType,
		Timestamp:     time.Date(2026, 11, 30, 12, 0, int(sequence), 123000000, time.UTC),
		SessionID:     "session-1",
		TaskID:        "task-1",
		AnalyzerID:    "analyzer-1",
		Message:       "message",
		Payload:       payload,
	}
}
