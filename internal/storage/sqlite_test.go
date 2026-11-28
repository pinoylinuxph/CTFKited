package storage

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func testSQLiteConfig(t *testing.T) SQLiteConfig {
	t.Helper()
	return SQLiteConfig{
		DataRoot:     filepath.Join(t.TempDir(), "data"),
		DatabasePath: filepath.Join("database", "ctfkited.db"),
		BusyTimeout:  5 * time.Second,
	}
}

func TestOpenConfiguresPrivateSQLite(t *testing.T) {
	config := testSQLiteConfig(t)
	db, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	assertPragmaInt(t, db, "foreign_keys", 1)
	assertPragmaInt(t, db, "busy_timeout", int64(config.BusyTimeout/time.Millisecond))
	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("read journal mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal mode = %q, want wal", journalMode)
	}

	databasePath := filepath.Join(config.DataRoot, config.DatabasePath)
	for _, path := range []string{config.DataRoot, filepath.Dir(databasePath)} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm()&0077 != 0 {
			t.Errorf("directory %s mode = %o, is broader than 0700", path, info.Mode().Perm())
		}
	}
	info, err := os.Stat(databasePath)
	if err != nil {
		t.Fatalf("stat database: %v", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Errorf("database mode = %o, is broader than 0600", info.Mode().Perm())
	}
}

func TestOpenEnforcesForeignKeys(t *testing.T) {
	db, err := Open(context.Background(), testSQLiteConfig(t))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, statement := range []string{
		"CREATE TABLE parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE child (parent_id INTEGER REFERENCES parent(id))",
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("exec %q: %v", statement, err)
		}
	}
	if _, err := db.Exec("INSERT INTO child(parent_id) VALUES (99)"); err == nil {
		t.Fatal("foreign-key violation unexpectedly succeeded")
	}
}

func TestOpenRejectsUnsafeConfiguration(t *testing.T) {
	base := testSQLiteConfig(t)
	cases := map[string]SQLiteConfig{
		"relative root":      {DataRoot: "data", DatabasePath: "db.sqlite", BusyTimeout: time.Second},
		"empty database":     {DataRoot: base.DataRoot, BusyTimeout: time.Second},
		"outside database":   {DataRoot: base.DataRoot, DatabasePath: filepath.Join(t.TempDir(), "db.sqlite"), BusyTimeout: time.Second},
		"traversal database": {DataRoot: base.DataRoot, DatabasePath: filepath.Join("..", "db.sqlite"), BusyTimeout: time.Second},
		"zero timeout":       {DataRoot: base.DataRoot, DatabasePath: "db.sqlite"},
		"large timeout":      {DataRoot: base.DataRoot, DatabasePath: "db.sqlite", BusyTimeout: maxBusyTimeout + time.Nanosecond},
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Open(context.Background(), config); err == nil {
				t.Fatal("Open() unexpectedly succeeded")
			} else if core.KindOf(err) != core.InvalidInput {
				t.Fatalf("error kind = %s, want %s", core.KindOf(err), core.InvalidInput)
			}
		})
	}

	nulConfig := base
	nulConfig.DatabasePath = "db\x00.sqlite"
	if _, err := Open(context.Background(), nulConfig); err == nil {
		t.Fatal("NUL database path unexpectedly succeeded")
	}
}

func TestOpenRejectsSymlinkRoot(t *testing.T) {
	temporary := t.TempDir()
	realRoot := filepath.Join(temporary, "real")
	linkRoot := filepath.Join(temporary, "link")
	if err := os.Mkdir(realRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := Open(context.Background(), SQLiteConfig{
		DataRoot:     linkRoot,
		DatabasePath: "db.sqlite",
		BusyTimeout:  time.Second,
	})
	if err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Open() error = %v, want invalid input", err)
	}
}

func TestOpenReopensAndCloses(t *testing.T) {
	config := testSQLiteConfig(t)
	first, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("first Open() error = %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	second, err := Open(context.Background(), config)
	if err != nil {
		t.Fatalf("second Open() error = %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if err := second.Ping(); err == nil {
		t.Fatal("Ping() after Close() unexpectedly succeeded")
	}
}

func TestOpenHonorsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, testSQLiteConfig(t)); err == nil {
		t.Fatal("Open() unexpectedly succeeded with cancelled context")
	} else if !errors.Is(err, context.Canceled) || core.KindOf(err) != core.Cancelled {
		t.Fatalf("error = %v, kind = %s; want cancelled context", err, core.KindOf(err))
	}
}

func assertPragmaInt(t *testing.T, db *sql.DB, pragma string, want int64) {
	t.Helper()
	var got int64
	if err := db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil {
		t.Fatalf("read pragma %s: %v", pragma, err)
	}
	if got != want {
		t.Errorf("pragma %s = %d, want %d", pragma, got, want)
	}
}
