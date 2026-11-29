package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

// The production migration set is compiled into the binary. Runtime callers
// cannot replace it with a path or SQL string.
//
//go:embed migrations/*.sql
var embeddedMigrations embed.FS

const migrationsDirectory = "migrations"

const migrationTableSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
)`

const migrationCleanupTimeout = time.Second

type migration struct {
	version  int
	name     string
	sql      []byte
	checksum string
}

type appliedMigration struct {
	version  int
	name     string
	checksum string
}

// Migrate applies the embedded production migration set to an already-opened
// database. The opener and its connection policy remain owned by Open.
func Migrate(ctx context.Context, db *sql.DB) error {
	return migrateWithFS(ctx, db, embeddedMigrations)
}

func migrateWithFS(ctx context.Context, db *sql.DB, migrationFS fs.FS) error {
	if ctx == nil {
		return migrationInvalid("migration context is required")
	}
	if db == nil {
		return migrationInvalid("database handle is required")
	}
	if err := ctx.Err(); err != nil {
		return migrationContextError("prepare sqlite migrations", err)
	}

	migrations, err := loadMigrations(migrationFS)
	if err != nil {
		return err
	}

	connection, err := db.Conn(ctx)
	if err != nil {
		return migrationContextError("acquire migration connection", err)
	}
	defer connection.Close()

	if _, err := connection.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return migrationContextError("acquire migration lock", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		cleanupContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), migrationCleanupTimeout)
		defer cancel()
		_, _ = connection.ExecContext(cleanupContext, "ROLLBACK")
	}()

	if err := ctx.Err(); err != nil {
		return migrationContextError("initialize sqlite migrations", err)
	}
	if _, err := connection.ExecContext(ctx, migrationTableSQL); err != nil {
		return migrationContextError("create migration history", err)
	}
	if err := validateMigrationTable(ctx, connection); err != nil {
		return err
	}

	applied, err := readAppliedMigrations(ctx, connection)
	if err != nil {
		return err
	}
	if err := validateMigrationHistory(applied, migrations); err != nil {
		return err
	}

	for _, next := range migrations[len(applied):] {
		if err := ctx.Err(); err != nil {
			return migrationContextError("apply sqlite migration", err)
		}
		if _, err := connection.ExecContext(ctx, string(next.sql)); err != nil {
			return migrationContextError("apply sqlite migration", err)
		}
		if _, err := connection.ExecContext(ctx,
			"INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
			next.version, next.name, next.checksum, time.Now().UTC().Format(time.RFC3339Nano),
		); err != nil {
			return migrationContextError("record sqlite migration", err)
		}
	}

	if _, err := connection.ExecContext(ctx, "COMMIT"); err != nil {
		return migrationContextError("commit sqlite migrations", err)
	}
	committed = true
	return nil
}

func loadMigrations(migrationFS fs.FS) ([]migration, error) {
	if migrationFS == nil {
		return nil, migrationInvalid("migration resources are required")
	}
	entries, err := fs.ReadDir(migrationFS, migrationsDirectory)
	if err != nil {
		return nil, migrationInvalidCause("read embedded migration resources", err)
	}
	if len(entries) == 0 {
		return nil, migrationInvalid("no migration resources are embedded")
	}

	migrations := make([]migration, 0, len(entries))
	seen := make(map[int]struct{}, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			return nil, migrationInvalid("migration resource directory is not allowed")
		}
		parsed, err := parseMigrationName(entry.Name())
		if err != nil {
			return nil, err
		}
		if _, exists := seen[parsed.version]; exists {
			return nil, migrationInvalid("duplicate migration version")
		}
		contents, err := fs.ReadFile(migrationFS, migrationsDirectory+"/"+entry.Name())
		if err != nil {
			return nil, migrationInvalidCause("read embedded migration", err)
		}
		if migrationSQLIsEmpty(contents) {
			return nil, migrationInvalid("migration SQL must not be empty")
		}
		checksum := sha256.Sum256(contents)
		parsed.sql = append([]byte(nil), contents...)
		parsed.checksum = hex.EncodeToString(checksum[:])
		migrations = append(migrations, parsed)
		seen[parsed.version] = struct{}{}
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	for index, current := range migrations {
		expected := index + 1
		if current.version != expected {
			return nil, migrationInvalid("migration versions must be contiguous from 0001")
		}
	}
	return migrations, nil
}

func parseMigrationName(name string) (migration, error) {
	if !utf8.ValidString(name) || len(name) < len("0001_a.sql") || !strings.HasSuffix(name, ".sql") {
		return migration{}, migrationInvalid("migration resource name is invalid")
	}
	base := strings.TrimSuffix(name, ".sql")
	if len(base) < 6 || base[4] != '_' {
		return migration{}, migrationInvalid("migration resource name is invalid")
	}
	for _, character := range base[:4] {
		if character < '0' || character > '9' {
			return migration{}, migrationInvalid("migration version is invalid")
		}
	}
	version, err := strconv.Atoi(base[:4])
	if err != nil || version < 1 {
		return migration{}, migrationInvalid("migration version is invalid")
	}
	slug := base[5:]
	if !validMigrationSlug(slug) {
		return migration{}, migrationInvalid("migration name is invalid")
	}
	return migration{version: version, name: name}, nil
}

func validMigrationSlug(slug string) bool {
	if slug == "" || strings.HasPrefix(slug, "-") || strings.HasSuffix(slug, "-") {
		return false
	}
	previousHyphen := false
	for _, character := range slug {
		switch {
		case character >= 'a' && character <= 'z', character >= '0' && character <= '9':
			previousHyphen = false
		case character == '-' && !previousHyphen:
			previousHyphen = true
		default:
			return false
		}
	}
	return true
}

func migrationSQLIsEmpty(contents []byte) bool {
	contents = bytes.TrimPrefix(contents, []byte{0xef, 0xbb, 0xbf})
	return len(bytes.TrimSpace(contents)) == 0
}

func validateMigrationTable(ctx context.Context, connection *sql.Conn) error {
	rows, err := connection.QueryContext(ctx, "PRAGMA table_info(schema_migrations)")
	if err != nil {
		return migrationContextError("inspect migration history", err)
	}
	defer rows.Close()

	type column struct {
		name     string
		typeName string
		notNull  int
		primary  int
	}
	columns := make([]column, 0, 4)
	for rows.Next() {
		var cid int
		var defaultValue any
		var current column
		if err := rows.Scan(&cid, &current.name, &current.typeName, &current.notNull, &defaultValue, &current.primary); err != nil {
			return migrationDatabaseError("inspect migration history", err)
		}
		columns = append(columns, current)
	}
	if err := rows.Err(); err != nil {
		return migrationContextError("inspect migration history", err)
	}
	if len(columns) != 4 {
		return migrationDatabaseError("validate migration history", errors.New("migration history schema is incompatible"))
	}
	for _, current := range columns {
		switch current.name {
		case "version":
			if !strings.EqualFold(current.typeName, "INTEGER") || current.primary != 1 {
				return migrationDatabaseError("validate migration history", errors.New("migration version column is incompatible"))
			}
		case "name", "checksum", "applied_at":
			if !strings.EqualFold(current.typeName, "TEXT") || current.notNull != 1 || current.primary != 0 {
				return migrationDatabaseError("validate migration history", errors.New("migration history column is incompatible"))
			}
		default:
			return migrationDatabaseError("validate migration history", errors.New("migration history has an unexpected column"))
		}
	}
	return nil
}

func readAppliedMigrations(ctx context.Context, connection *sql.Conn) ([]appliedMigration, error) {
	rows, err := connection.QueryContext(ctx, "SELECT version, name, checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, migrationContextError("read migration history", err)
	}
	defer rows.Close()

	var applied []appliedMigration
	for rows.Next() {
		var current appliedMigration
		if err := rows.Scan(&current.version, &current.name, &current.checksum); err != nil {
			return nil, migrationDatabaseError("read migration history", err)
		}
		applied = append(applied, current)
	}
	if err := rows.Err(); err != nil {
		return nil, migrationContextError("read migration history", err)
	}
	return applied, nil
}

func validateMigrationHistory(applied []appliedMigration, migrations []migration) error {
	if len(applied) > len(migrations) {
		return migrationDatabaseError("validate migration history", errors.New("database has unknown migrations"))
	}
	for index, current := range applied {
		expected := migrations[index]
		if current.version != expected.version || current.name != expected.name || current.checksum != expected.checksum {
			return migrationDatabaseError("validate migration history", errors.New("applied migration does not match its embedded resource"))
		}
	}
	return nil
}

func migrationInvalid(message string) error {
	return core.NewError(core.InvalidInput, "validate sqlite migrations", message, nil, false)
}

func migrationInvalidCause(operation string, cause error) error {
	return core.NewError(core.InvalidInput, operation, "embedded migration resources are invalid", cause, false)
}

func migrationDatabaseError(operation string, cause error) error {
	return core.NewError(core.Database, operation, "local database migration failed", cause, false)
}

func migrationContextError(operation string, cause error) error {
	if errors.Is(cause, context.Canceled) {
		return core.NewError(core.Cancelled, operation, "local database migration cancelled", cause, true)
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		return core.NewError(core.Timeout, operation, "local database migration timed out", cause, true)
	}
	return migrationDatabaseError(operation, cause)
}
