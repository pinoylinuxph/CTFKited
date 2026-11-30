package reporting

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
	"github.com/pinoylinuxph/ctfkited/internal/storage"
)

func TestSessionFilesWritesBoundedReportsAndEvents(t *testing.T) {
	root := privateTempRoot(t)
	files, err := NewSessionFiles(root, core.SessionID("session-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()

	if mode := modeOf(t, files.Root()); mode != 0o700 {
		t.Fatalf("session mode = %o, want 700", mode)
	}
	e := validEvent(1, files.sessionID)
	if err := files.AppendEvent(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if err := files.AppendEvent(context.Background(), e); err == nil {
		t.Fatal("duplicate sequence was accepted")
	}
	if err := files.AppendEvent(context.Background(), validEvent(2, files.sessionID)); err != nil {
		t.Fatal(err)
	}

	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	manifest := Manifest{
		SchemaVersion: ReportSchemaVersion, ApplicationVersion: "1", AnalyzerVersion: "1",
		SessionID: files.sessionID, TaskID: core.TaskID("task-1"), InputDescription: "fixture",
		Platform: "linux", Mode: core.ModeSafe, StartedAt: started,
		CompletionState: core.StatusCompleted, ReportSchemaVersion: ReportSchemaVersion,
	}
	summary := Summary{SchemaVersion: ReportSchemaVersion, SessionID: files.sessionID, TaskID: core.TaskID("task-1"), Status: core.StatusCompleted, StartedAt: started}
	if err := files.WriteManifest(context.Background(), manifest); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteSummary(context.Background(), summary, "completed\n"); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteFindings(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteFlags(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest.json", "summary.json", "summary.txt", "findings.json", "flags.json", "events.jsonl"} {
		info, err := os.Stat(filepath.Join(files.Root(), name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	var decoded Manifest
	contents, err := os.ReadFile(filepath.Join(files.Root(), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(contents, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ReportSchemaVersion != ReportSchemaVersion {
		t.Fatalf("report schema = %d", decoded.ReportSchemaVersion)
	}
}

func TestSessionFilesRejectsUnsafeRootsAndIDs(t *testing.T) {
	unsafeRoot := t.TempDir()
	if err := os.Chmod(unsafeRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionFiles(unsafeRoot, "unsafe-root"); err == nil {
		t.Fatal("broad-permission root was accepted")
	}
	for _, test := range []struct {
		root string
		id   core.SessionID
	}{
		{root: "relative", id: "ok"},
		{root: privateTempRoot(t), id: "../escape"},
		{root: privateTempRoot(t), id: "/absolute"},
		{root: privateTempRoot(t), id: "with/slash"},
	} {
		if _, err := NewSessionFiles(test.root, test.id); err == nil {
			t.Errorf("NewSessionFiles(%q, %q) accepted unsafe input", test.root, test.id)
		}
	}
}

func TestSessionFilesRejectsExistingPartialEventStreamAndUnsupportedSchema(t *testing.T) {
	root := privateTempRoot(t)
	sessionRoot := filepath.Join(root, "session-partial")
	for _, directory := range []string{sessionRoot, filepath.Join(sessionRoot, "logs"), filepath.Join(sessionRoot, "artifacts")} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sessionRoot, "events.jsonl"), []byte(`{"sequence":1`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionFiles(root, "session-partial"); err == nil {
		t.Fatal("partial existing event stream was accepted")
	}
	files, err := NewSessionFiles(privateTempRoot(t), "session-schema")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	manifest := Manifest{SchemaVersion: 2, ReportSchemaVersion: 2, SessionID: files.sessionID}
	if err := files.WriteManifest(context.Background(), manifest); !errors.Is(err, errUnsupported) {
		t.Fatalf("unsupported manifest schema error = %v", err)
	}
}

func TestSessionFilesRejectsCancelledWritesAndSymlinkReferences(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-2")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := files.AppendEvent(ctx, validEvent(1, files.sessionID)); err == nil {
		t.Fatal("cancelled append succeeded")
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(files.Root(), "artifacts", "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	digest := sha256.Sum256([]byte("secret"))
	err = files.verifyArtifacts(context.Background(), []ArtifactReference{{ID: "artifact-1", RelativePath: "artifacts/linked", SHA256: hex.EncodeToString(digest[:]), SizeBytes: 6}})
	if err == nil || !strings.Contains(err.Error(), "private regular") {
		t.Fatalf("symlink reference error = %v", err)
	}
}

func TestSessionFilesBindsTaskAndRejectsTerminalContinuation(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-task", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	if err := files.AppendEvent(context.Background(), validEvent(1, files.sessionID)); err != nil {
		t.Fatal(err)
	}
	wrongTask := validEvent(2, files.sessionID)
	wrongTask.TaskID = "task-2"
	if err := files.AppendEvent(context.Background(), wrongTask); err == nil {
		t.Fatal("wrong-task event was accepted")
	}
	if err := files.AppendEvent(context.Background(), terminalEvent(2, files.sessionID)); err != nil {
		t.Fatal(err)
	}
	if err := files.AppendEvent(context.Background(), validEvent(3, files.sessionID)); err == nil {
		t.Fatal("event after terminal event was accepted")
	}
}

func TestSessionFilesRejectsSecretManifestAndParentSymlink(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-safe")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	manifest := Manifest{SchemaVersion: 1, ApplicationVersion: "1", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, Parameters: json.RawMessage(`{"token":"secret"}`), StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}
	if err := files.WriteManifest(context.Background(), manifest); err == nil {
		t.Fatal("secret-bearing manifest was accepted")
	}

	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "sample.bin")
	contents := []byte("outside")
	if err := os.WriteFile(outsideFile, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(files.Root(), "artifacts", "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	digest := sha256.Sum256(contents)
	if err := files.verifyArtifacts(context.Background(), []ArtifactReference{{ID: "artifact-parent-link", RelativePath: "artifacts/escape/sample.bin", SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(contents))}}); err == nil {
		t.Fatal("parent symlink reference was accepted")
	}
}

func TestSessionFilesKeepsManifestAbsentWhenDerivedWriteFails(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-atomic")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	if err := os.Mkdir(filepath.Join(files.Root(), "flags.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	input := ReportInput{
		Manifest: Manifest{SchemaVersion: 1, ApplicationVersion: "1", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1},
		Summary:  Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusCompleted, StartedAt: started},
	}
	if err := files.Reconstruct(context.Background(), input, "completed\n"); err == nil {
		t.Fatal("reconstruction unexpectedly succeeded")
	}
	if _, err := os.Stat(filepath.Join(files.Root(), "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("manifest exists after failed reconstruction: %v", err)
	}
}

func TestSessionFilesPreservesPreviousManifestOnDerivedFailure(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-preserve")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	old := Manifest{SchemaVersion: 1, ApplicationVersion: "old", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "old", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusPartial, ReportSchemaVersion: 1}
	if err := files.WriteManifest(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	oldBytes, err := os.ReadFile(filepath.Join(files.Root(), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(files.Root(), "flags.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	input := ReportInput{Manifest: Manifest{SchemaVersion: 1, ApplicationVersion: "new", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "new", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}, Summary: Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusCompleted, StartedAt: started}}
	if err := files.Reconstruct(context.Background(), input, "completed\n"); err == nil {
		t.Fatal("reconstruction unexpectedly succeeded")
	}
	newBytes, err := os.ReadFile(filepath.Join(files.Root(), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(newBytes) != string(oldBytes) {
		t.Fatal("previous manifest was not preserved")
	}
}

func TestSessionFilesRollsBackEveryReportOnCommitFailure(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-rollback")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	oldManifest := Manifest{SchemaVersion: 1, ApplicationVersion: "old", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "old", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusPartial, ReportSchemaVersion: 1}
	oldSummary := Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusPartial, StartedAt: started}
	if err := files.WriteManifest(context.Background(), oldManifest); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteSummary(context.Background(), oldSummary, "old\n"); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteFindings(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := files.WriteFlags(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	oldBytes := make(map[string]string)
	for _, name := range []string{"manifest.json", "summary.json", "summary.txt", "findings.json", "flags.json"} {
		contents, readErr := os.ReadFile(filepath.Join(files.Root(), name))
		if readErr != nil {
			t.Fatal(readErr)
		}
		oldBytes[name] = string(contents)
	}
	files.renamePath = func(old, new string) error {
		if filepath.Base(new) == "flags.json" && strings.Contains(filepath.Base(old), ".ctfkited-report-") {
			return errors.New("injected report replacement failure")
		}
		return os.Rename(old, new)
	}
	newInput := ReportInput{Manifest: Manifest{SchemaVersion: 1, ApplicationVersion: "new", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "new", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}, Summary: Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusCompleted, StartedAt: started}}
	if err := files.Reconstruct(context.Background(), newInput, "new\n"); err == nil {
		t.Fatal("injected replacement failure was not returned")
	}
	for name, expected := range oldBytes {
		contents, readErr := os.ReadFile(filepath.Join(files.Root(), name))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(contents) != expected {
			t.Fatalf("%s was not restored after rollback", name)
		}
	}
}

func TestSessionFilesReconstructFromAcceptedRepositories(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-repositories", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	findingSource := &fakeFindingSource{}
	flagSource := &fakeFlagSource{}
	artifactSource := &fakeArtifactSource{}
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	manifest := Manifest{SchemaVersion: 1, ApplicationVersion: "1", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}
	summary := Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusCompleted, StartedAt: started}
	if err := files.ReconstructFromRepositories(context.Background(), RepositorySource{Findings: findingSource, Flags: flagSource, Artifacts: artifactSource, Limit: 10}, manifest, summary, "completed\n"); err != nil {
		t.Fatal(err)
	}
	if findingSource.calls != 1 || flagSource.calls != 1 || artifactSource.calls != 1 {
		t.Fatalf("repository calls = %d/%d/%d, want 1/1/1", findingSource.calls, flagSource.calls, artifactSource.calls)
	}
}

func TestSessionFilesReconstructsPopulatedRepositoriesAndRejectsOutOfScope(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-populated", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	contents := []byte("accepted artifact")
	artifactPath := filepath.Join(files.Root(), "artifacts", "accepted.bin")
	if err := os.WriteFile(artifactPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(contents)
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	finding := core.Finding{ID: "finding-1", SessionID: files.sessionID, AnalyzerID: "analyzer-1", Type: "observation", Summary: "accepted", Confidence: core.ConfidenceHigh, VerificationStatus: core.VerificationObserved, Timestamp: started}
	findings := &fakeFindingSource{records: []storage.FindingRecord{{Finding: finding, TaskID: "task-1"}}}
	flags := &fakeFlagSource{records: []storage.FlagCandidateRecord{{ID: "flag-1", SessionID: files.sessionID, NormalizedValue: "flag", FirstSeen: started, LastSeen: started, Confidence: core.ConfidenceMedium, VerificationStatus: core.VerificationObserved}}}
	artifacts := &fakeArtifactSource{records: []storage.ArtifactRecord{{Artifact: core.Artifact{ID: "artifact-1", SessionID: files.sessionID, TaskID: "task-1", RelativePath: "artifacts/accepted.bin", SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(contents)), Timestamp: started}}}}
	manifest := Manifest{SchemaVersion: 1, ApplicationVersion: "1", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}
	summary := Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusCompleted, FindingCount: 1, FlagCount: 1, ArtifactCount: 1, StartedAt: started}
	if err := files.ReconstructFromRepositories(context.Background(), RepositorySource{Findings: findings, Flags: flags, Artifacts: artifacts, Limit: 10}, manifest, summary, "completed\n"); err != nil {
		t.Fatal(err)
	}
	findingJSON, err := os.ReadFile(filepath.Join(files.Root(), "findings.json"))
	if err != nil || !strings.Contains(string(findingJSON), "finding-1") {
		t.Fatalf("findings report = %q, err = %v", findingJSON, err)
	}
	outOfScope := *findings
	outOfScope.records = []storage.FindingRecord{{Finding: finding, TaskID: "task-2"}}
	badSummary := summary
	badSummary.FindingCount = 1
	if err := files.ReconstructFromRepositories(context.Background(), RepositorySource{Findings: &outOfScope, Flags: flags, Artifacts: artifacts, Limit: 10}, manifest, badSummary, "completed\n"); err == nil {
		t.Fatal("out-of-scope accepted finding was not rejected")
	}
}

func TestSessionFilesBindsDirectReportsToTask(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-direct", "task-1")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	manifest := Manifest{SchemaVersion: 1, ApplicationVersion: "1", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-2", InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1}
	if err := files.WriteManifest(context.Background(), manifest); err == nil {
		t.Fatal("direct report accepted mismatched manifest task")
	}
	summary := Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-2", Status: core.StatusCompleted, StartedAt: started}
	if err := files.WriteSummary(context.Background(), summary, "summary\n"); err == nil {
		t.Fatal("direct report accepted mismatched summary task")
	}
	finding := FindingReport{ID: "finding-1", SessionID: files.sessionID, TaskID: "task-2", AnalyzerID: "analyzer-1", Summary: "mismatch", Confidence: core.ConfidenceHigh, VerificationStatus: core.VerificationObserved, Timestamp: started}
	if err := files.WriteFindings(context.Background(), []FindingReport{finding}); err == nil {
		t.Fatal("direct report accepted mismatched finding task")
	}
}

func TestSessionFilesReconstructVerifiesContainedHash(t *testing.T) {
	files, err := NewSessionFiles(privateTempRoot(t), "session-3")
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	artifactPath := filepath.Join(files.Root(), "artifacts", "sample.bin")
	contents := []byte("evidence")
	if err := os.WriteFile(artifactPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(contents)
	started := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	input := ReportInput{
		Manifest:  Manifest{SchemaVersion: 1, ApplicationVersion: "1", AnalyzerVersion: "1", SessionID: files.sessionID, TaskID: "task-1", InputDescription: "fixture", Platform: "linux", Mode: core.ModeSafe, StartedAt: started, CompletionState: core.StatusCompleted, ReportSchemaVersion: 1},
		Summary:   Summary{SchemaVersion: 1, SessionID: files.sessionID, TaskID: "task-1", Status: core.StatusCompleted, StartedAt: started},
		Artifacts: []ArtifactReference{{ID: "artifact-1", RelativePath: "artifacts/sample.bin", SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(contents))}},
	}
	if err := files.Reconstruct(context.Background(), input, "completed\n"); err != nil {
		t.Fatal(err)
	}
	input.Artifacts[0].SHA256 = strings.Repeat("0", 64)
	if err := files.Reconstruct(context.Background(), input, "completed\n"); err == nil {
		t.Fatal("hash mismatch was accepted")
	}
}

func validEvent(sequence uint64, sessionID core.SessionID) event.Envelope {
	return event.Envelope{
		SchemaVersion: event.SchemaVersion,
		Sequence:      sequence,
		Type:          event.TypeStarted,
		Timestamp:     time.Date(2026, 1, 2, 3, 4, 5, int(sequence), time.UTC),
		SessionID:     sessionID,
		TaskID:        "task-1",
		AnalyzerID:    "analyzer-1",
		Message:       "started",
		Payload:       event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusRunning}},
	}
}

func terminalEvent(sequence uint64, sessionID core.SessionID) event.Envelope {
	eventEnvelope := validEvent(sequence, sessionID)
	eventEnvelope.Type = event.TypeCompleted
	eventEnvelope.Payload = event.Payload{Lifecycle: &event.LifecyclePayload{Status: core.StatusCompleted}}
	return eventEnvelope
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func privateTempRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

type fakeFindingSource struct {
	calls   int
	records []storage.FindingRecord
}

func (source *fakeFindingSource) ListForTask(context.Context, core.TaskID, int) ([]storage.FindingRecord, error) {
	source.calls++
	return append([]storage.FindingRecord(nil), source.records...), nil
}

type fakeFlagSource struct {
	calls   int
	records []storage.FlagCandidateRecord
}

func (source *fakeFlagSource) List(context.Context, core.SessionID, int) ([]storage.FlagCandidateRecord, error) {
	source.calls++
	return append([]storage.FlagCandidateRecord(nil), source.records...), nil
}

type fakeArtifactSource struct {
	calls   int
	records []storage.ArtifactRecord
}

func (source *fakeArtifactSource) ListForTask(context.Context, core.TaskID, int) ([]storage.ArtifactRecord, error) {
	source.calls++
	return append([]storage.ArtifactRecord(nil), source.records...), nil
}
