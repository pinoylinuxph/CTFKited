package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestMigrateCreatesV1SchemaAndIsIdempotent(t *testing.T) {
	db := openMigrationTestDB(t)
	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("first Migrate() error = %v", err)
	}
	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("second Migrate() error = %v", err)
	}

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatalf("migration count: %v", err)
	}
	if count != 1 {
		t.Fatalf("migration count = %d, want 1", count)
	}
	for _, table := range []string{
		"sessions", "tasks", "analyzers", "events", "findings", "artifacts",
		"flag_candidates", "flag_candidate_evidence", "tool_executions", "configuration_snapshots",
	} {
		var name string
		if err := db.QueryRow("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&name); err != nil {
			t.Fatalf("table %s: %v", table, err)
		}
	}
}

func TestMigrateAppliesUpgradeAndRejectsChangedAppliedResource(t *testing.T) {
	db := openMigrationTestDB(t)
	first := testMigrationFS(
		"CREATE TABLE first (id INTEGER PRIMARY KEY)",
	)
	if err := migrateWithFS(context.Background(), db, first); err != nil {
		t.Fatalf("initial migrate: %v", err)
	}
	upgraded := fstest.MapFS{
		"migrations/0001_first.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE first (id INTEGER PRIMARY KEY)"),
		},
		"migrations/0002_second.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE second (id INTEGER PRIMARY KEY)"),
		},
	}
	if err := migrateWithFS(context.Background(), db, upgraded); err != nil {
		t.Fatalf("upgrade migrate: %v", err)
	}
	if _, err := db.Exec("INSERT INTO second (id) VALUES (1)"); err != nil {
		t.Fatalf("upgraded table unavailable: %v", err)
	}

	changed := testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY, changed TEXT)")
	if err := migrateWithFS(context.Background(), db, changed); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("changed migration error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
}

func TestMigrateRejectsMalformedSetsBeforeOpeningDatabase(t *testing.T) {
	cases := map[string]fs.FS{
		"gap": fstest.MapFS{
			"migrations/0001_first.sql": &fstest.MapFile{
				Data: []byte("CREATE TABLE first (id INTEGER PRIMARY KEY)"),
			},
			"migrations/0003_third.sql": &fstest.MapFile{
				Data: []byte("CREATE TABLE third (id INTEGER PRIMARY KEY)"),
			},
		},
		"duplicate": duplicateMigrationFS(),
		"empty": fstest.MapFS{
			"migrations/0001_empty.sql": &fstest.MapFile{
				Data: []byte(" \n\t"),
			},
		},
		"bad name": fstest.MapFS{
			"migrations/0001_NotValid.sql": &fstest.MapFile{
				Data: []byte("CREATE TABLE first (id INTEGER PRIMARY KEY)"),
			},
		},
	}
	for name, migrationFS := range cases {
		t.Run(name, func(t *testing.T) {
			db := openMigrationTestDB(t)
			if err := migrateWithFS(context.Background(), db, migrationFS); err == nil || core.KindOf(err) != core.InvalidInput {
				t.Fatalf("error = %v, kind = %s; want invalid input", err, core.KindOf(err))
			}
			var count int
			if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'").Scan(&count); err != nil {
				t.Fatalf("schema history query: %v", err)
			}
			if count != 0 {
				t.Fatal("malformed migration created schema history")
			}
		})
	}
}

func TestMigrateRollsBackFailedBatch(t *testing.T) {
	db := openMigrationTestDB(t)
	migrationFS := fstest.MapFS{
		"migrations/0001_first.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE first (id INTEGER PRIMARY KEY)"),
		},
		"migrations/0002_broken.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE second (id INTEGER PRIMARY KEY); SELECT missing FROM nowhere"),
		},
	}
	if err := migrateWithFS(context.Background(), db, migrationFS); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
	for _, table := range []string{"schema_migrations", "first", "second"} {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&count); err != nil {
			t.Fatalf("table %s query: %v", table, err)
		}
		if count != 0 {
			t.Errorf("table %s exists after rollback", table)
		}
	}
	if err := migrateWithFS(context.Background(), db, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)")); err != nil {
		t.Fatalf("migration after failed batch: %v", err)
	}
}

func TestMigrateHonorsCancellation(t *testing.T) {
	db := openMigrationTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Migrate(ctx, db); err == nil || !errors.Is(err, context.Canceled) || core.KindOf(err) != core.Cancelled {
		t.Fatalf("error = %v, kind = %s; want cancelled context", err, core.KindOf(err))
	}
}

func TestMigrateRecordsExactChecksumAndTimestamp(t *testing.T) {
	db := openMigrationTestDB(t)
	if err := Migrate(context.Background(), db); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	contents, err := fs.ReadFile(embeddedMigrations, "migrations/0001_initial.sql")
	if err != nil {
		t.Fatalf("read embedded migration: %v", err)
	}
	hash := sha256.Sum256(contents)
	var version int
	var name, checksum, appliedAt string
	if err := db.QueryRow("SELECT version, name, checksum, applied_at FROM schema_migrations").Scan(&version, &name, &checksum, &appliedAt); err != nil {
		t.Fatalf("read migration history: %v", err)
	}
	if version != 1 || name != "0001_initial.sql" || checksum != hex.EncodeToString(hash[:]) {
		t.Fatalf("migration history = (%d, %q, %q), want version/name/checksum for embedded resource", version, name, checksum)
	}
	if timestamp, err := time.Parse(time.RFC3339Nano, appliedAt); err != nil || timestamp.IsZero() {
		t.Fatalf("applied_at = %q, want RFC3339 timestamp: %v", appliedAt, err)
	}
}

func TestMigrateCancellationWhileLockIsHeld(t *testing.T) {
	config := testSQLiteConfig(t)
	holder, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("holder Open() error = %v", err)
	}
	defer holder.Close()
	contender, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("contender Open() error = %v", err)
	}
	defer contender.Close()
	lockConnection, err := holder.Conn(context.Background())
	if err != nil {
		t.Fatalf("holder connection: %v", err)
	}
	defer lockConnection.Close()
	if _, err := lockConnection.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("acquire holder lock: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = migrateWithFS(ctx, contender, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)"))
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || core.KindOf(err) != core.Timeout {
		t.Fatalf("canceled lock wait error = %v, kind = %s; want timeout", err, core.KindOf(err))
	}
	if _, err := lockConnection.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("release holder lock: %v", err)
	}
	assertNoMigrationObjects(t, contender, "schema_migrations", "first")
	if err := migrateWithFS(context.Background(), contender, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)")); err != nil {
		t.Fatalf("migration after canceled lock wait: %v", err)
	}
}

func TestMigrateReturnsBoundedLockTimeout(t *testing.T) {
	config := testSQLiteConfig(t)
	config.BusyTimeout = time.Millisecond
	holder, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("holder Open() error = %v", err)
	}
	defer holder.Close()
	contender, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("contender Open() error = %v", err)
	}
	defer contender.Close()
	lockConnection, err := holder.Conn(context.Background())
	if err != nil {
		t.Fatalf("holder connection: %v", err)
	}
	defer lockConnection.Close()
	if _, err := lockConnection.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("acquire holder lock: %v", err)
	}

	err = migrateWithFS(context.Background(), contender, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)"))
	if err == nil || (core.KindOf(err) != core.Database && core.KindOf(err) != core.Timeout) {
		t.Fatalf("lock timeout error = %v, kind = %s; want bounded database/timeout error", err, core.KindOf(err))
	}
	if _, err := lockConnection.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("release holder lock: %v", err)
	}
	assertNoMigrationObjects(t, contender, "schema_migrations", "first")
	if err := migrateWithFS(context.Background(), contender, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)")); err != nil {
		t.Fatalf("migration after lock timeout: %v", err)
	}
}

func TestMigrateRejectsCorruptAppliedHistory(t *testing.T) {
	t.Run("unknown version", func(t *testing.T) {
		db := openMigrationTestDB(t)
		if err := Migrate(context.Background(), db); err != nil {
			t.Fatalf("initial Migrate() error = %v", err)
		}
		if _, err := db.Exec("INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (2, '0002_unknown.sql', 'unknown', '2026-11-29T00:00:00Z')"); err != nil {
			t.Fatalf("insert unknown history row: %v", err)
		}
		if err := Migrate(context.Background(), db); err == nil || core.KindOf(err) != core.Database {
			t.Fatalf("unknown history error = %v, kind = %s; want database error", err, core.KindOf(err))
		}
	})

	t.Run("lower version omitted", func(t *testing.T) {
		db := openMigrationTestDB(t)
		if _, err := db.Exec(migrationTableSQL); err != nil {
			t.Fatalf("create migration history: %v", err)
		}
		if _, err := db.Exec("INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (2, '0002_unknown.sql', 'unknown', '2026-11-29T00:00:00Z')"); err != nil {
			t.Fatalf("insert gapped history row: %v", err)
		}
		if err := Migrate(context.Background(), db); err == nil || core.KindOf(err) != core.Database {
			t.Fatalf("gapped history error = %v, kind = %s; want database error", err, core.KindOf(err))
		}
	})
}

func TestMigrateSerializesConcurrentOpeners(t *testing.T) {
	config := testSQLiteConfig(t)
	first, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("first Open() error = %v", err)
	}
	defer first.Close()
	second, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("second Open() error = %v", err)
	}
	defer second.Close()

	var wait sync.WaitGroup
	errorsFound := make(chan error, 2)
	for _, db := range []*sql.DB{first, second} {
		wait.Add(1)
		go func(database *sql.DB) {
			defer wait.Done()
			errorsFound <- migrateWithFS(context.Background(), database, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)"))
		}(db)
	}
	wait.Wait()
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Fatalf("concurrent migrate error = %v", err)
		}
	}
}

func TestMigrateRejectsIncompatibleHistoryTable(t *testing.T) {
	db := openMigrationTestDB(t)
	if _, err := db.Exec("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY)"); err != nil {
		t.Fatalf("create incompatible history: %v", err)
	}
	if err := migrateWithFS(context.Background(), db, testMigrationFS("CREATE TABLE first (id INTEGER PRIMARY KEY)")); err == nil || core.KindOf(err) != core.Database {
		t.Fatalf("error = %v, kind = %s; want database error", err, core.KindOf(err))
	}
}

func openMigrationTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(context.Background(), testSQLiteConfig(t))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func assertNoMigrationObjects(t *testing.T, db *sql.DB, names ...string) {
	t.Helper()
	for _, name := range names {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&count); err != nil {
			t.Fatalf("migration object %s query: %v", name, err)
		}
		if count != 0 {
			t.Fatalf("migration object %s exists after failed migration", name)
		}
	}
}

func testMigrationFS(sqlText string) fs.FS {
	return fstest.MapFS{
		"migrations/0001_first.sql": &fstest.MapFile{
			Data: []byte(sqlText),
		},
	}
}

func duplicateMigrationFS() fs.FS {
	return fstest.MapFS{
		"migrations/0001_first.sql": {
			Data: []byte("CREATE TABLE first (id INTEGER PRIMARY KEY)"),
		},
		"migrations/0001_other.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE other (id INTEGER PRIMARY KEY)"),
		},
	}
}
