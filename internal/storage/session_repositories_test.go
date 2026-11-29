package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestSessionRepositoryCreatesAndReadsAtomicBundle(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	bundle := testSessionBundle()
	if err := repository.CreateSessionBundle(context.Background(), bundle); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}

	session, err := repository.GetSession(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.ID != bundle.Session.ID || session.AnalyzerID != bundle.Session.AnalyzerID || session.State != core.StatusPending {
		t.Fatalf("session = %#v, want persisted session identity and pending state", session)
	}
	if string(session.ParametersJSON) != string(bundle.Session.ParametersJSON) {
		t.Fatalf("parameters_json = %q, want exact bytes %q", session.ParametersJSON, bundle.Session.ParametersJSON)
	}

	task, err := repository.GetTask(context.Background(), bundle.InitialTask.ID)
	if err != nil {
		t.Fatalf("GetTask() error = %v", err)
	}
	if task.SessionID != bundle.Session.ID || task.AnalyzerID != bundle.Session.AnalyzerID || task.Attempt != 1 {
		t.Fatalf("task = %#v, want session relationship and attempt 1", task)
	}

	analyzers, err := repository.ListAnalyzerSnapshots(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("ListAnalyzerSnapshots() error = %v", err)
	}
	if len(analyzers) != 2 || analyzers[0].AnalyzerID != "crypto" || analyzers[1].AnalyzerID != "forensic" {
		t.Fatalf("analyzer snapshots = %#v, want deterministic ID order", analyzers)
	}

	configuration, err := repository.GetConfigurationSnapshot(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("GetConfigurationSnapshot() error = %v", err)
	}
	hash := sha256.Sum256(bundle.Configuration.EffectiveConfigJSON)
	if configuration.ConfigSHA256 != hex.EncodeToString(hash[:]) || string(configuration.EffectiveConfigJSON) != string(bundle.Configuration.EffectiveConfigJSON) {
		t.Fatalf("configuration = %#v, want exact bytes and computed checksum", configuration)
	}
}

func TestSessionRepositoryBundleRollsBackOnDuplicateSession(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	bundle := testSessionBundle()
	if err := repository.CreateSessionBundle(context.Background(), bundle); err != nil {
		t.Fatalf("first CreateSessionBundle() error = %v", err)
	}
	duplicate := testSessionBundle()
	duplicate.InitialTask.ID = "task-duplicate"
	if err := repository.CreateSessionBundle(context.Background(), duplicate); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("duplicate CreateSessionBundle() error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM tasks").Scan(&count); err != nil {
		t.Fatalf("task count: %v", err)
	}
	if count != 1 {
		t.Fatalf("task count = %d, want 1 after rolled-back duplicate", count)
	}
}

func TestSessionRepositoryBundleRollsBackOnCommitFailure(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	failingRepository := &SessionRepository{
		db: db,
		commitTransaction: func(*sql.Tx) error {
			return errors.New("forced commit failure")
		},
	}
	if err := failingRepository.CreateSessionBundle(context.Background(), testSessionBundle()); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("commit-failed CreateSessionBundle() error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	var sessions, tasks int
	if err := db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&sessions); err != nil {
		t.Fatalf("session count: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM tasks").Scan(&tasks); err != nil {
		t.Fatalf("task count: %v", err)
	}
	if sessions != 0 || tasks != 0 {
		t.Fatalf("rows after failed commit = sessions:%d tasks:%d, want zero", sessions, tasks)
	}
	if err := repository.CreateSessionBundle(context.Background(), testSessionBundle()); err != nil {
		t.Fatalf("retry after failed commit: %v", err)
	}
}

func TestSessionRepositoryStorageRejectsForeignKeyOrphan(t *testing.T) {
	db := openRepositoryTestDB(t)
	_, err := db.Exec(`INSERT INTO tasks
        (id, session_id, analyzer_id, operation, state, attempt, started_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"orphan-task", "missing-session", "forensic", "inspect", core.StatusPending, 1,
		formatRepositoryTime(time.Date(2026, time.November, 29, 0, 0, 0, 0, time.UTC)))
	if err == nil {
		t.Fatal("orphan task insert succeeded; want foreign-key failure")
	}
}

func TestSessionRepositoryReturnsTypedNotFoundForSnapshots(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	if _, err := repository.GetSession(context.Background(), "missing-session"); err == nil || core.KindOf(err) != core.Database || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing GetSession() error = %v, kind = %s; want typed not-found database error", err, core.KindOf(err))
	}
	if _, err := repository.ListAnalyzerSnapshots(context.Background(), "missing-session"); err == nil || core.KindOf(err) != core.Database || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing ListAnalyzerSnapshots() error = %v, kind = %s; want typed not-found database error", err, core.KindOf(err))
	}
	if _, err := repository.GetConfigurationSnapshot(context.Background(), "missing-session"); err == nil || core.KindOf(err) != core.Database || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing GetConfigurationSnapshot() error = %v, kind = %s; want typed not-found database error", err, core.KindOf(err))
	}
}

func TestSessionRepositoryRejectsInvalidBundleBeforeTransaction(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	cases := map[string]struct {
		mutate func(*SessionBundle)
		kind   core.Kind
	}{
		"unknown mode": {
			mutate: func(bundle *SessionBundle) { bundle.Session.Mode = "unknown" },
			kind:   core.InvalidInput,
		},
		"mismatched task": {
			mutate: func(bundle *SessionBundle) { bundle.InitialTask.SessionID = "other-session" },
			kind:   core.InvalidInput,
		},
		"duplicate analyzer": {
			mutate: func(bundle *SessionBundle) { bundle.Analyzers[1].AnalyzerID = bundle.Analyzers[0].AnalyzerID },
			kind:   core.Database,
		},
		"invalid config": {
			mutate: func(bundle *SessionBundle) { bundle.Configuration.EffectiveConfigJSON = []byte("not-json") },
			kind:   core.InvalidInput,
		},
		"terminal initial task": {
			mutate: func(bundle *SessionBundle) { bundle.InitialTask.State = core.StatusCompleted },
			kind:   core.InvalidInput,
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			bundle := testSessionBundle()
			test.mutate(&bundle)
			if err := repository.CreateSessionBundle(context.Background(), bundle); err == nil || core.KindOf(err) != test.kind {
				t.Fatalf("CreateSessionBundle() error = %v, kind = %s; want %s", err, core.KindOf(err), test.kind)
			}
		})
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&count); err != nil {
		t.Fatalf("session count: %v", err)
	}
	if count != 0 {
		t.Fatalf("session count = %d, want 0 after invalid bundles", count)
	}
}

func TestSessionRepositoryRejectsOversizedInputs(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	cases := map[string]func(*SessionBundle){
		"session id": func(bundle *SessionBundle) {
			bundle.Session.ID = core.SessionID(strings.Repeat("x", maxRepositoryIDBytes+1))
		},
		"session text": func(bundle *SessionBundle) {
			bundle.Session.Command = strings.Repeat("x", maxRepositoryTextBytes+1)
		},
		"session json": func(bundle *SessionBundle) {
			bundle.Session.ParametersJSON = []byte(`{"value":"` + strings.Repeat("x", maxRepositoryJSONBytes) + `"}`)
		},
		"analyzer json": func(bundle *SessionBundle) {
			bundle.Analyzers[0].CapabilitiesJSON = []byte(`{"value":"` + strings.Repeat("x", maxAnalyzerJSONBytes) + `"}`)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bundle := testSessionBundle()
			mutate(&bundle)
			if err := repository.CreateSessionBundle(context.Background(), bundle); err == nil || core.KindOf(err) != core.InvalidInput {
				t.Fatalf("CreateSessionBundle() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
			}
		})
	}
}

func TestSessionRepositoryHonorsCancellationAndAllowsRetry(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	bundle := testSessionBundle()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := repository.CreateSessionBundle(ctx, bundle); err == nil || !errors.Is(err, context.Canceled) || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled CreateSessionBundle() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
	if err := repository.CreateSessionBundle(context.Background(), bundle); err != nil {
		t.Fatalf("retry CreateSessionBundle() error = %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repository.GetSession(cancelled, bundle.Session.ID); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled GetSession() error = %v; want context cancellation", err)
	}
	if _, err := repository.ListSessions(cancelled, 10); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ListSessions() error = %v; want context cancellation", err)
	}
	if _, err := repository.ListTasks(cancelled, bundle.Session.ID, 10); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ListTasks() error = %v; want context cancellation", err)
	}
	if _, err := repository.ListAnalyzerSnapshots(cancelled, bundle.Session.ID); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ListAnalyzerSnapshots() error = %v; want context cancellation", err)
	}
	if _, err := repository.GetConfigurationSnapshot(cancelled, bundle.Session.ID); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled GetConfigurationSnapshot() error = %v; want context cancellation", err)
	}
	if err := repository.UpdateSessionState(cancelled, SessionStateUpdate{ID: bundle.Session.ID, State: core.StatusRunning}); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled UpdateSessionState() error = %v; want context cancellation", err)
	}
	if err := repository.UpdateTaskState(cancelled, TaskStateUpdate{ID: bundle.InitialTask.ID, State: core.StatusRunning}); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled UpdateTaskState() error = %v; want context cancellation", err)
	}
}

func TestSessionRepositoryUpdatesLifecycleAndOrdersQueries(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	first := testSessionBundle()
	second := testSessionBundle()
	second.Session.ID = "session-2"
	second.InitialTask.ID = "task-2"
	second.InitialTask.SessionID = second.Session.ID
	second.Configuration.SessionID = second.Session.ID
	for index := range second.Analyzers {
		second.Analyzers[index].SessionID = second.Session.ID
	}
	second.Session.StartedAt = second.Session.StartedAt.Add(time.Minute)
	second.InitialTask.StartedAt = second.Session.StartedAt
	if err := repository.CreateSessionBundle(context.Background(), first); err != nil {
		t.Fatalf("first bundle: %v", err)
	}
	if err := repository.CreateSessionBundle(context.Background(), second); err != nil {
		t.Fatalf("second bundle: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO tasks
        (id, session_id, analyzer_id, operation, state, attempt, started_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)`, "task-0", first.Session.ID, first.Session.AnalyzerID,
		"inspect-secondary", core.StatusPending, 1, formatRepositoryTime(first.Session.StartedAt)); err != nil {
		t.Fatalf("insert secondary task: %v", err)
	}
	ended := time.Date(2026, time.November, 29, 1, 0, 0, 0, time.UTC)
	if err := repository.UpdateTaskState(context.Background(), TaskStateUpdate{
		ID:                 first.InitialTask.ID,
		State:              core.StatusFailed,
		EndedAt:            &ended,
		ErrorKind:          core.Parser,
		ErrorMessage:       "parser failed",
		CancellationReason: "",
	}); err != nil {
		t.Fatalf("UpdateTaskState() error = %v", err)
	}
	if err := repository.UpdateSessionState(context.Background(), SessionStateUpdate{
		ID:      first.Session.ID,
		State:   core.StatusFailed,
		EndedAt: &ended,
	}); err != nil {
		t.Fatalf("UpdateSessionState() error = %v", err)
	}
	updatedSession, err := repository.GetSession(context.Background(), first.Session.ID)
	if err != nil {
		t.Fatalf("GetSession() after update error = %v", err)
	}
	if updatedSession.Command != first.Session.Command || !updatedSession.StartedAt.Equal(first.Session.StartedAt) || updatedSession.OutputDirectory != first.Session.OutputDirectory || string(updatedSession.ParametersJSON) != string(first.Session.ParametersJSON) {
		t.Fatalf("session identity metadata changed during lifecycle update: %#v", updatedSession)
	}
	tasks, err := repository.ListTasks(context.Background(), first.Session.ID, 10)
	if err != nil {
		t.Fatalf("ListTasks() error = %v", err)
	}
	if len(tasks) != 2 || tasks[0].ID != "task-0" || tasks[1].State != core.StatusFailed || tasks[1].ErrorKind != core.Parser {
		t.Fatalf("tasks = %#v, want deterministic oldest-first task order", tasks)
	}
	sessions, err := repository.ListSessions(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(sessions) != 2 || sessions[0].ID != second.Session.ID || sessions[1].ID != first.Session.ID {
		t.Fatalf("sessions = %#v, want newest-first deterministic order", sessions)
	}
	if _, err := repository.GetTask(context.Background(), "missing-task"); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("missing GetTask() error = %v, kind = %s; want database not-found error", err, core.KindOf(err))
	}
}

func TestSessionRepositoryReturnsDefensiveJSONCopies(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	bundle := testSessionBundle()
	if err := repository.CreateSessionBundle(context.Background(), bundle); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	bundle.Session.ParametersJSON[0] = 'X'
	bundle.Configuration.EffectiveConfigJSON[0] = 'X'
	session, err := repository.GetSession(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if string(session.ParametersJSON) != `{"timeout":120}` {
		t.Fatalf("stored parameters changed through input mutation: %q", session.ParametersJSON)
	}
	configuration, err := repository.GetConfigurationSnapshot(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("GetConfigurationSnapshot() error = %v", err)
	}
	configuration.EffectiveConfigJSON[0] = 'X'
	again, err := repository.GetConfigurationSnapshot(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("second GetConfigurationSnapshot() error = %v", err)
	}
	if string(again.EffectiveConfigJSON) != `{"limits":{"max_requests":100}}` {
		t.Fatalf("stored configuration changed through output mutation: %q", again.EffectiveConfigJSON)
	}
	analyzers, err := repository.ListAnalyzerSnapshots(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("ListAnalyzerSnapshots() error = %v", err)
	}
	analyzers[0].CapabilitiesJSON[0] = 'X'
	analyzers[0].ConfigurationSchemaJSON[0] = 'X'
	againAnalyzers, err := repository.ListAnalyzerSnapshots(context.Background(), bundle.Session.ID)
	if err != nil {
		t.Fatalf("second ListAnalyzerSnapshots() error = %v", err)
	}
	if againAnalyzers[0].AnalyzerID != "crypto" || string(againAnalyzers[0].CapabilitiesJSON) != `{"accepted_input_types":["text"]}` {
		t.Fatalf("stored analyzer capabilities changed through output mutation: %q", againAnalyzers[0].CapabilitiesJSON)
	}
	if string(againAnalyzers[0].ConfigurationSchemaJSON) != `{"version":"1"}` {
		t.Fatalf("stored analyzer schema changed through output mutation: %q", againAnalyzers[0].ConfigurationSchemaJSON)
	}
}

func TestSessionRepositoryRejectsOversizedTaskMetadata(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	bundle := testSessionBundle()
	if err := repository.CreateSessionBundle(context.Background(), bundle); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	ended := time.Date(2026, time.November, 29, 1, 0, 0, 0, time.UTC)
	cases := map[string]TaskStateUpdate{
		"error message": {
			ID:           bundle.InitialTask.ID,
			State:        core.StatusFailed,
			EndedAt:      &ended,
			ErrorKind:    core.Parser,
			ErrorMessage: strings.Repeat("x", maxRepositoryTextBytes+1),
		},
		"cancellation reason": {
			ID:                 bundle.InitialTask.ID,
			State:              core.StatusCancelled,
			EndedAt:            &ended,
			CancellationReason: strings.Repeat("x", maxRepositoryTextBytes+1),
		},
	}
	for name, update := range cases {
		t.Run(name, func(t *testing.T) {
			if err := repository.UpdateTaskState(context.Background(), update); err == nil || core.KindOf(err) != core.InvalidInput {
				t.Fatalf("UpdateTaskState() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
			}
		})
	}
}

func TestSessionRepositoryRejectsInvalidReadArguments(t *testing.T) {
	db := openRepositoryTestDB(t)
	repository, err := NewSessionRepository(db)
	if err != nil {
		t.Fatalf("NewSessionRepository() error = %v", err)
	}
	if _, err := repository.ListSessions(context.Background(), 0); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("zero ListSessions() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if _, err := repository.ListTasks(context.Background(), "session-1", maxRepositoryPageSize+1); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("large ListTasks() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if _, err := repository.GetSession(context.Background(), ""); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("empty GetSession() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func openRepositoryTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(context.Background(), testSQLiteConfig(t))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if err := Migrate(context.Background(), db); err != nil {
		_ = db.Close()
		t.Fatalf("Migrate() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func testSessionBundle() SessionBundle {
	started := time.Date(2026, time.November, 29, 0, 0, 0, 0, time.UTC)
	return SessionBundle{
		Session: SessionRecord{
			ID:                "session-1",
			AnalyzerID:        "forensic",
			Command:           "forensic",
			TargetDescription: "input.bin",
			Mode:              core.ModeSafe,
			State:             core.StatusPending,
			StartedAt:         started,
			OutputDirectory:   "/tmp/ctfkited-results/session-1",
			AppVersion:        "0.1.0",
			HostPlatform:      "linux/amd64",
			ParametersJSON:    []byte(`{"timeout":120}`),
		},
		InitialTask: TaskRecord{
			ID:         "task-1",
			SessionID:  "session-1",
			AnalyzerID: "forensic",
			Operation:  "inspect",
			State:      core.StatusPending,
			Attempt:    1,
			StartedAt:  started,
		},
		Analyzers: []AnalyzerSnapshot{
			{
				SessionID:               "session-1",
				AnalyzerID:              "forensic",
				Version:                 "1.0.0",
				CapabilitiesJSON:        []byte(`{"accepted_input_types":["file"]}`),
				ConfigurationSchemaJSON: []byte(`{"version":"1"}`),
			},
			{
				SessionID:               "session-1",
				AnalyzerID:              "crypto",
				Version:                 "1.0.0",
				CapabilitiesJSON:        []byte(`{"accepted_input_types":["text"]}`),
				ConfigurationSchemaJSON: []byte(`{"version":"1"}`),
			},
		},
		Configuration: ConfigurationSnapshotInput{
			SessionID:           "session-1",
			EffectiveConfigJSON: []byte(`{"limits":{"max_requests":100}}`),
			CapturedAt:          started,
		},
	}
}
