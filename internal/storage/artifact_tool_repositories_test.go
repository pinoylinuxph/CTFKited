package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestArtifactRepositoryPersistsRelationshipsAndDeterministicQueries(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewArtifactRepository(db)
	if err != nil {
		t.Fatalf("NewArtifactRepository() error = %v", err)
	}
	first := testArtifactRecord(session, "artifact-1", evidenceTestTime(1))
	if err := repository.Create(context.Background(), first); err != nil {
		t.Fatalf("Create(first) error = %v", err)
	}
	second := testArtifactRecord(session, "artifact-2", evidenceTestTime(2))
	second.Artifact.ParentArtifactID = first.Artifact.ID
	second.Artifact.RelativePath = "artifacts/child.bin"
	if err := repository.Create(context.Background(), second); err != nil {
		t.Fatalf("Create(second) error = %v", err)
	}

	stored, err := repository.Get(context.Background(), first.Artifact.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if stored.Artifact != first.Artifact {
		t.Fatalf("stored artifact = %#v, want full metadata round trip %#v", stored, first)
	}
	stored.Artifact.RelativePath = "mutated"
	again, err := repository.Get(context.Background(), first.Artifact.ID)
	if err != nil {
		t.Fatalf("second Get() error = %v", err)
	}
	if again.Artifact.RelativePath == "mutated" {
		t.Fatal("artifact record was not defensively copied")
	}

	artifacts, err := repository.List(context.Background(), session.Session.ID, 10)
	if err != nil || len(artifacts) != 2 || artifacts[0].Artifact.ID != first.Artifact.ID || artifacts[1].Artifact.ID != second.Artifact.ID {
		t.Fatalf("List() = %#v, error = %v; want timestamp/ID order", artifacts, err)
	}
	children, err := repository.ListChildren(context.Background(), session.Session.ID, first.Artifact.ID, 10)
	if err != nil || len(children) != 1 || children[0].Artifact.ID != second.Artifact.ID {
		t.Fatalf("ListChildren() = %#v, error = %v; want one child", children, err)
	}
	byTask, err := repository.ListForTask(context.Background(), session.InitialTask.ID, 1)
	if err != nil || len(byTask) != 1 || byTask[0].Artifact.ID != first.Artifact.ID {
		t.Fatalf("ListForTask(limit=1) = %#v, error = %v; want first artifact", byTask, err)
	}
}

func TestArtifactRepositoryRejectsUnsafeMetadataAndRelationships(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	other := testOtherSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), other); err != nil {
		t.Fatalf("Create other session: %v", err)
	}
	repository, err := NewArtifactRepository(db)
	if err != nil {
		t.Fatalf("NewArtifactRepository() error = %v", err)
	}
	cases := map[string]func(*ArtifactRecord){
		"absolute path": func(record *ArtifactRecord) {
			record.Artifact.RelativePath = "/tmp/input.bin"
		},
		"NUL path": func(record *ArtifactRecord) {
			record.Artifact.RelativePath = "artifacts/\x00input.bin"
		},
		"traversal path": func(record *ArtifactRecord) {
			record.Artifact.RelativePath = "artifacts/../input.bin"
		},
		"uppercase hash": func(record *ArtifactRecord) {
			record.Artifact.SHA256 = strings.Repeat("A", 64)
		},
		"non-hex hash": func(record *ArtifactRecord) {
			record.Artifact.SHA256 = strings.Repeat("z", 64)
		},
		"negative size": func(record *ArtifactRecord) {
			record.Artifact.SizeBytes = -1
		},
		"oversized text": func(record *ArtifactRecord) {
			record.Artifact.MediaType = strings.Repeat("x", maxRepositoryTextBytes+1)
		},
		"missing task": func(record *ArtifactRecord) {
			record.Artifact.TaskID = "missing-task"
		},
		"cross-session parent": func(record *ArtifactRecord) {
			record.Artifact.ParentArtifactID = "other-parent"
		},
	}
	if err := repository.Create(context.Background(), testArtifactRecord(session, "other-parent", evidenceTestTime(1))); err != nil {
		t.Fatalf("seed parent: %v", err)
	}
	if _, err := db.Exec(`UPDATE artifacts SET session_id = ? WHERE id = ?`, other.Session.ID, "other-parent"); err != nil {
		t.Fatalf("move parent fixture: %v", err)
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			record := testArtifactRecord(session, "artifact-"+name, evidenceTestTime(2))
			mutate(&record)
			if err := repository.Create(context.Background(), record); err == nil {
				t.Fatal("Create() unexpectedly succeeded")
			} else if name == "missing task" || name == "cross-session parent" {
				if core.KindOf(err) != core.Database && core.KindOf(err) != core.InvalidInput {
					t.Fatalf("error kind = %s, want database or invalid input", core.KindOf(err))
				}
			} else if core.KindOf(err) != core.InvalidInput {
				t.Fatalf("error kind = %s, want invalid input", core.KindOf(err))
			}
		})
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM artifacts").Scan(&count); err != nil {
		t.Fatalf("artifact count: %v", err)
	}
	if count != 1 {
		t.Fatalf("artifact count = %d, want only the seed row", count)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := repository.Create(cancelled, testArtifactRecord(session, "cancelled", evidenceTestTime(3))); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled Create() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
}

func TestArtifactRepositoryRejectsDuplicateIdentityAndBoundsQueries(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewArtifactRepository(db)
	if err != nil {
		t.Fatalf("NewArtifactRepository() error = %v", err)
	}
	record := testArtifactRecord(session, "artifact-duplicate", evidenceTestTime(1))
	if err := repository.Create(context.Background(), record); err != nil {
		t.Fatalf("first Create() error = %v", err)
	}
	duplicateID := record
	duplicateID.Artifact.RelativePath = "artifacts/duplicate-id.bin"
	if err := repository.Create(context.Background(), duplicateID); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("duplicate ID Create() error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	duplicate := record
	duplicate.Artifact.ID = "artifact-other"
	if err := repository.Create(context.Background(), duplicate); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("duplicate path Create() error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	if _, err := repository.List(context.Background(), session.Session.ID, maxRepositoryPageSize+1); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("oversized List() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if _, err := repository.Get(context.Background(), "missing-artifact"); err == nil || core.KindOf(err) != core.Database || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing Get() error = %v, kind = %s; want typed not-found", err, core.KindOf(err))
	}
}

func TestToolExecutionRepositoryPersistsSanitizedMetadataAndFinalizesOnce(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewToolExecutionRepository(db)
	if err != nil {
		t.Fatalf("NewToolExecutionRepository() error = %v", err)
	}
	record := testToolExecutionRecord(session, "tool-1", evidenceTestTime(1))
	if err := repository.Start(context.Background(), record); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if err := repository.Start(context.Background(), record); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("duplicate Start() error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	stored, err := repository.Get(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("Get(active) error = %v", err)
	}
	if stored.SessionID != record.SessionID || stored.TaskID != record.TaskID || stored.Adapter != record.Adapter || stored.Tool != record.Tool || stored.Version != record.Version || stored.SandboxProfile != record.SandboxProfile || stored.StdoutLogPath != record.StdoutLogPath || stored.StderrLogPath != record.StderrLogPath || strings.Contains(string(stored.ArgumentsJSON), "secret-value") || stored.ExitStatus != nil || stored.EndedAt != nil {
		t.Fatalf("active tool record leaked secret or terminal fields: %#v", stored)
	}
	stored.ArgumentsJSON[0] = 'x'
	again, err := repository.Get(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("second Get(active) error = %v", err)
	}
	if again.ArgumentsJSON[0] == 'x' {
		t.Fatal("tool arguments were not defensively copied")
	}

	if err := repository.Complete(context.Background(), record.ID, ToolExecutionCompletion{EndedAt: evidenceTestTime(0), ExitStatus: 1}); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("early Complete() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if err := repository.Complete(context.Background(), record.ID, ToolExecutionCompletion{
		EndedAt:      evidenceTestTime(2),
		ExitStatus:   0,
		Truncated:    true,
		ErrorKind:    core.ToolExecution,
		ErrorMessage: "token=secret-error",
	}); err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	finished, err := repository.Get(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("Get(finished) error = %v", err)
	}
	if finished.EndedAt == nil || finished.ExitStatus == nil || *finished.ExitStatus != 0 || !finished.Truncated || finished.ErrorKind != core.ToolExecution || strings.Contains(finished.ErrorMessage, "secret-error") {
		t.Fatalf("finished tool record = %#v, want sanitized terminal metadata", finished)
	}
	if err := repository.Complete(context.Background(), record.ID, ToolExecutionCompletion{EndedAt: evidenceTestTime(3), ExitStatus: 1}); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("second Complete() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	list, err := repository.ListForTask(context.Background(), session.InitialTask.ID, 10)
	if err != nil || len(list) != 1 || list[0].ID != record.ID {
		t.Fatalf("ListForTask() = %#v, error = %v; want one record", list, err)
	}
	bySession, err := repository.List(context.Background(), session.Session.ID, 1)
	if err != nil || len(bySession) != 1 || bySession[0].ID != record.ID {
		t.Fatalf("List(limit=1) = %#v, error = %v; want one finalized record", bySession, err)
	}
	if _, err := repository.Get(context.Background(), "missing-tool"); err == nil || core.KindOf(err) != core.Database || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing tool Get() error = %v, kind = %s; want typed not-found", err, core.KindOf(err))
	}
}

func TestToolExecutionRepositoryRejectsUnsafeInputAndCancellation(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	other := testOtherSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), other); err != nil {
		t.Fatalf("Create other session: %v", err)
	}
	repository, err := NewToolExecutionRepository(db)
	if err != nil {
		t.Fatalf("NewToolExecutionRepository() error = %v", err)
	}
	cases := map[string]func(*ToolExecutionRecord){
		"invalid JSON": func(record *ToolExecutionRecord) {
			record.ArgumentsJSON = []byte("not-json")
		},
		"scalar JSON": func(record *ToolExecutionRecord) {
			record.ArgumentsJSON = []byte(`null`)
		},
		"oversized JSON": func(record *ToolExecutionRecord) {
			record.ArgumentsJSON = []byte(`["` + strings.Repeat("x", maxToolArgumentsJSONBytes) + `"]`)
		},
		"oversized ID": func(record *ToolExecutionRecord) {
			record.ID = core.ToolExecutionID(strings.Repeat("x", maxRepositoryIDBytes+1))
		},
		"oversized adapter": func(record *ToolExecutionRecord) {
			record.Adapter = strings.Repeat("x", maxRepositoryTextBytes+1)
		},
		"oversized error": func(record *ToolExecutionRecord) {
			record.ErrorMessage = strings.Repeat("x", maxRepositoryTextBytes+1)
		},
		"NUL path": func(record *ToolExecutionRecord) {
			record.StdoutLogPath = "logs/\x00stdout.log"
		},
		"path escape": func(record *ToolExecutionRecord) {
			record.StdoutLogPath = "../stdout.log"
		},
		"unknown error": func(record *ToolExecutionRecord) {
			record.ErrorKind = "unknown"
		},
		"missing task": func(record *ToolExecutionRecord) {
			record.TaskID = "missing-task"
		},
		"cross-session task": func(record *ToolExecutionRecord) {
			record.TaskID = other.InitialTask.ID
		},
		"deep JSON": func(record *ToolExecutionRecord) {
			value := "0"
			for index := 0; index <= maxJSONSanitizeDepth; index++ {
				value = "[" + value + "]"
			}
			record.ArgumentsJSON = []byte(value)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			record := testToolExecutionRecord(session, "tool-"+name, evidenceTestTime(1))
			mutate(&record)
			if err := repository.Start(context.Background(), record); err == nil {
				t.Fatal("Start() unexpectedly succeeded")
			} else if name == "missing task" || name == "cross-session task" {
				if core.KindOf(err) != core.Database && core.KindOf(err) != core.InvalidInput {
					t.Fatalf("error kind = %s, want database or invalid input", core.KindOf(err))
				}
			} else if core.KindOf(err) != core.InvalidInput {
				t.Fatalf("error kind = %s, want invalid input", core.KindOf(err))
			}
		})
	}
	if err := repository.Start(context.Background(), testToolExecutionRecord(session, "tool-valid", evidenceTestTime(2))); err != nil {
		t.Fatalf("valid Start() error = %v", err)
	}
	validRecord := testToolExecutionRecord(session, "tool-cancel-retry", evidenceTestTime(3))
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := repository.Start(cancelled, validRecord); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled Start() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
	if err := repository.Start(context.Background(), validRecord); err != nil {
		t.Fatalf("retry Start() error = %v", err)
	}
	if _, err := repository.List(cancelled, session.Session.ID, 10); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancelled List() error = %v, kind = %s; want cancelled", err, core.KindOf(err))
	}
}

func TestArtifactRepositoryRollsBackOnCommitFailureAndRetries(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	record := testArtifactRecord(session, "artifact-commit", evidenceTestTime(1))
	failing := &ArtifactRepository{db: db, commitTransaction: func(*sql.Tx) error {
		return errors.New("forced commit failure")
	}}
	if err := failing.Create(context.Background(), record); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("commit-failed Create() error = %v, kind = %s; want database", err, core.KindOf(err))
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM artifacts").Scan(&count); err != nil {
		t.Fatalf("artifact count: %v", err)
	}
	if count != 0 {
		t.Fatalf("artifact count after failed commit = %d, want zero", count)
	}
	repository, err := NewArtifactRepository(db)
	if err != nil {
		t.Fatalf("NewArtifactRepository() error = %v", err)
	}
	if err := repository.Create(context.Background(), record); err != nil {
		t.Fatalf("retry Create() error = %v", err)
	}
}

func TestToolExecutionRepositoryRollsBackOnCommitFailureAndRetries(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	record := testToolExecutionRecord(session, "tool-commit", evidenceTestTime(1))
	failing := &ToolExecutionRepository{db: db, commitTransaction: func(*sql.Tx) error {
		return errors.New("forced commit failure")
	}}
	if err := failing.Start(context.Background(), record); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("commit-failed Start() error = %v, kind = %s; want database", err, core.KindOf(err))
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM tool_executions").Scan(&count); err != nil {
		t.Fatalf("tool execution count: %v", err)
	}
	if count != 0 {
		t.Fatalf("tool execution count after failed commit = %d, want zero", count)
	}
	repository, err := NewToolExecutionRepository(db)
	if err != nil {
		t.Fatalf("NewToolExecutionRepository() error = %v", err)
	}
	if err := repository.Start(context.Background(), record); err != nil {
		t.Fatalf("retry Start() error = %v", err)
	}
	failingComplete := &ToolExecutionRepository{db: db, commitTransaction: func(*sql.Tx) error {
		return errors.New("forced complete commit failure")
	}}
	if err := failingComplete.Complete(context.Background(), record.ID, ToolExecutionCompletion{EndedAt: evidenceTestTime(2), ExitStatus: 0}); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("commit-failed Complete() error = %v, kind = %s; want database", err, core.KindOf(err))
	}
	active, err := repository.Get(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("Get(after failed Complete) error = %v", err)
	}
	if active.EndedAt != nil || active.ExitStatus != nil {
		t.Fatal("failed Complete() finalized the tool execution")
	}
	if err := repository.Complete(context.Background(), record.ID, ToolExecutionCompletion{EndedAt: evidenceTestTime(2), ExitStatus: 0}); err != nil {
		t.Fatalf("retry Complete() error = %v", err)
	}
}

func TestToolExecutionRepositoryRejectsMalformedStoredValues(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewToolExecutionRepository(db)
	if err != nil {
		t.Fatalf("NewToolExecutionRepository() error = %v", err)
	}
	record := testToolExecutionRecord(session, "tool-malformed", evidenceTestTime(1))
	if err := repository.Start(context.Background(), record); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if _, err := db.Exec("PRAGMA ignore_check_constraints = ON"); err != nil {
		t.Fatalf("enable ignored checks: %v", err)
	}
	defer db.Exec("PRAGMA ignore_check_constraints = OFF")
	if _, err := db.Exec("UPDATE tool_executions SET arguments_json = ? WHERE id = ?", "null", record.ID); err != nil {
		t.Fatalf("corrupt arguments JSON: %v", err)
	}
	if _, err := repository.Get(context.Background(), record.ID); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("malformed arguments Get() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
	if _, err := db.Exec("UPDATE tool_executions SET arguments_json = ?, truncated = ? WHERE id = ?", string(record.ArgumentsJSON), 2, record.ID); err != nil {
		t.Fatalf("corrupt truncation flag: %v", err)
	}
	if _, err := repository.Get(context.Background(), record.ID); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("malformed truncation Get() error = %v, kind = %s; want invalid input", err, core.KindOf(err))
	}
}

func TestArtifactRepositoryCancelsWhileWaitingForConnection(t *testing.T) {
	db := openRepositoryTestDB(t)
	session := testSessionBundle()
	if err := newTestSessionRepository(db).CreateSessionBundle(context.Background(), session); err != nil {
		t.Fatalf("CreateSessionBundle() error = %v", err)
	}
	repository, err := NewArtifactRepository(db)
	if err != nil {
		t.Fatalf("NewArtifactRepository() error = %v", err)
	}
	connection, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("reserve database connection: %v", err)
	}
	defer connection.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, queryErr := repository.List(ctx, session.Session.ID, 10)
		result <- queryErr
	}()
	deadline := time.Now().Add(time.Second)
	for db.Stats().WaitCount == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if db.Stats().WaitCount == 0 {
		t.Fatal("repository query did not wait for the reserved connection")
	}
	cancel()
	select {
	case queryErr := <-result:
		if queryErr == nil || core.KindOf(queryErr) != core.Cancelled {
			t.Fatalf("waiting List() error = %v, kind = %s; want cancelled", queryErr, core.KindOf(queryErr))
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled repository query did not return")
	}
}

func testArtifactRecord(session SessionBundle, id string, timestamp time.Time) ArtifactRecord {
	return ArtifactRecord{Artifact: core.Artifact{
		ID:                 core.ArtifactID(id),
		SessionID:          session.Session.ID,
		TaskID:             session.InitialTask.ID,
		RelativePath:       "artifacts/input.bin",
		SHA256:             strings.Repeat("a", 64),
		SizeBytes:          12,
		MediaType:          "application/octet-stream",
		Classification:     "binary",
		ProducingOperation: "forensic.inspect",
		Relationship:       "input",
		Timestamp:          timestamp,
	}}
}

func testToolExecutionRecord(session SessionBundle, id string, startedAt time.Time) ToolExecutionRecord {
	return ToolExecutionRecord{
		ID:             core.ToolExecutionID(id),
		SessionID:      session.Session.ID,
		TaskID:         session.InitialTask.ID,
		Adapter:        "strings",
		Tool:           "strings",
		Version:        "1.0.0",
		ArgumentsJSON:  []byte(`["--token=secret-value","artifacts/input.bin"]`),
		StartedAt:      startedAt,
		StdoutLogPath:  "logs/tool.stdout",
		StderrLogPath:  "logs/tool.stderr",
		SandboxProfile: "none",
	}
}
