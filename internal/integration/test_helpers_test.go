package integration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
	"github.com/pinoylinuxph/ctfkited/internal/reporting"
	"github.com/pinoylinuxph/ctfkited/internal/storage"
)

type integrationState struct {
	root      string
	database  string
	db        *sql.DB
	session   storage.SessionBundle
	files     *reporting.SessionFiles
	events    *storage.EventRepository
	findings  *storage.FindingRepository
	flags     *storage.FlagCandidateRepository
	artifacts *storage.ArtifactRepository
	sessions  *storage.SessionRepository
}

func newIntegrationState(t *testing.T) *integrationState {
	t.Helper()
	root := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(root, "ctfkited.db")
	db, err := storage.Open(context.Background(), storage.SQLiteConfig{DataRoot: root, DatabasePath: database, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	session := integrationSessionBundle(root)
	sessions, err := storage.NewSessionRepository(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	events, err := storage.NewEventRepository(db)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := storage.NewFindingRepository(db)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := storage.NewFlagCandidateRepository(db)
	if err != nil {
		t.Fatal(err)
	}
	artifacts, err := storage.NewArtifactRepository(db)
	if err != nil {
		t.Fatal(err)
	}
	files, err := reporting.NewSessionFiles(filepath.Join(root, "results"), session.Session.ID, session.InitialTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	return &integrationState{root: root, database: database, db: db, session: session, files: files, events: events, findings: findings, flags: flags, artifacts: artifacts, sessions: sessions}
}

func integrationSessionBundle(root string) storage.SessionBundle {
	started := time.Date(2026, 11, 30, 12, 0, 0, 1, time.UTC)
	return storage.SessionBundle{
		Session:       storage.SessionRecord{ID: "integration-session", AnalyzerID: "forensic", Command: "forensic", TargetDescription: "fixture.bin", Mode: core.ModeSafe, State: core.StatusPending, StartedAt: started, OutputDirectory: filepath.Join(root, "results", "integration-session"), AppVersion: "test", HostPlatform: "linux/amd64", ParametersJSON: []byte(`{"limits":{"max_bytes":1024}}`)},
		InitialTask:   storage.TaskRecord{ID: "integration-task", SessionID: "integration-session", AnalyzerID: "forensic", Operation: "inspect", State: core.StatusPending, Attempt: 1, StartedAt: started},
		Analyzers:     []storage.AnalyzerSnapshot{{SessionID: "integration-session", AnalyzerID: "forensic", Version: "1", CapabilitiesJSON: []byte(`{"accepted_input_types":["file"]}`), ConfigurationSchemaJSON: []byte(`{"version":"1"}`)}},
		Configuration: storage.ConfigurationSnapshotInput{SessionID: "integration-session", EffectiveConfigJSON: []byte(`{"limits":{"max_bytes":1024}}`), CapturedAt: started},
	}
}

type durableEventSink struct {
	db      *storage.EventRepository
	files   *reporting.SessionFiles
	mu      sync.Mutex
	count   int
	failAt  int
	failErr error
}

type failingPublisher struct{ err error }

func (publisher failingPublisher) Publish(context.Context, event.Envelope) error {
	return publisher.err
}

type integrationReferences struct{}

func (integrationReferences) ValidateReferences(context.Context, core.SessionID, core.TaskID, []core.FindingID, []core.ArtifactID) error {
	return nil
}

func (sink *durableEventSink) Deliver(ctx context.Context, envelope event.Envelope) error {
	sink.mu.Lock()
	sink.count++
	count := sink.count
	sink.mu.Unlock()
	if sink.failAt > 0 && count >= sink.failAt {
		if sink.failErr != nil {
			return sink.failErr
		}
		return errors.New("injected durable event failure")
	}
	if sink.db != nil {
		if err := sink.db.Append(ctx, envelope); err != nil {
			return err
		}
	}
	if sink.files != nil {
		if err := sink.files.AppendEvent(ctx, envelope); err != nil {
			return err
		}
	}
	return nil
}

func integrationEvent(sequence uint64, sessionID core.SessionID, taskID core.TaskID, eventType event.Type) event.Envelope {
	status := core.StatusRunning
	if eventType == event.TypeCompleted {
		status = core.StatusCompleted
	} else if eventType == event.TypeCancelled {
		status = core.StatusCancelled
	}
	return event.Envelope{SchemaVersion: event.SchemaVersion, Sequence: sequence, Type: eventType, Timestamp: time.Date(2026, 11, 30, 12, 0, int(sequence), int(sequence), time.UTC), SessionID: sessionID, TaskID: taskID, AnalyzerID: "forensic", Message: string(eventType), Payload: event.Payload{Lifecycle: &event.LifecyclePayload{Status: status}}}
}

func closeAndReopenDB(t *testing.T, state *integrationState) *sql.DB {
	t.Helper()
	if err := state.db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(context.Background(), storage.SQLiteConfig{DataRoot: state.root, DatabasePath: state.database, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Migrate(context.Background(), db); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	return db
}
