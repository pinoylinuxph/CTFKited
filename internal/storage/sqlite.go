// Package storage owns CTFKited's local SQLite connection policy.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	_ "modernc.org/sqlite"
)

const (
	sqliteDriver       = "sqlite"
	maxBusyTimeout     = 5 * time.Minute
	minimumBusyTimeout = time.Millisecond
)

// SQLiteConfig contains the already-resolved private storage inputs used by
// Open. The opener does not read environment variables or choose a default
// source-tree path.
type SQLiteConfig struct {
	DataRoot     string
	DatabasePath string
	BusyTimeout  time.Duration
}

// Open creates or opens the validated private SQLite database and applies the
// connection policy required by the persistence layer.
func Open(ctx context.Context, config SQLiteConfig) (*sql.DB, error) {
	if ctx == nil {
		return nil, invalidInput("context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, contextError("open sqlite database", err)
	}

	databasePath, created, err := prepareDatabasePath(config)
	if err != nil {
		return nil, err
	}

	db, err := sql.Open(sqliteDriver, databasePath)
	if err != nil {
		if created {
			cleanupCreatedDatabase(databasePath)
		}
		return nil, databaseError("open sqlite database", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	closeOnError := func(openErr error) (*sql.DB, error) {
		_ = db.Close()
		if created {
			cleanupCreatedDatabase(databasePath)
		}
		return nil, openErr
	}

	if err := db.PingContext(ctx); err != nil {
		return closeOnError(contextError("ping sqlite database", err))
	}
	connection, err := db.Conn(ctx)
	if err != nil {
		return closeOnError(contextError("acquire sqlite connection", err))
	}
	if err := configureConnection(ctx, connection, config.BusyTimeout); err != nil {
		_ = connection.Close()
		return closeOnError(err)
	}
	if err := connection.Close(); err != nil {
		return closeOnError(databaseError("close sqlite initialization connection", err))
	}

	return db, nil
}

func configureConnection(ctx context.Context, connection *sql.Conn, timeout time.Duration) error {
	timeoutMS := timeout.Milliseconds()
	statements := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		fmt.Sprintf("PRAGMA busy_timeout = %d", timeoutMS),
	}
	for _, statement := range statements {
		if _, err := connection.ExecContext(ctx, statement); err != nil {
			return contextOrDatabaseError("configure sqlite connection", err)
		}
	}

	var foreignKeys int
	if err := connection.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return contextOrDatabaseError("verify sqlite foreign keys", err)
	}
	if foreignKeys != 1 {
		return databaseError("verify sqlite foreign keys", errors.New("foreign-key enforcement is disabled"))
	}

	var journalMode string
	if err := connection.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return contextOrDatabaseError("verify sqlite journal mode", err)
	}
	if !strings.EqualFold(strings.TrimSpace(journalMode), "wal") {
		return databaseError("verify sqlite journal mode", errors.New("wal mode is not active"))
	}

	var busyTimeout int64
	if err := connection.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		return contextOrDatabaseError("verify sqlite busy timeout", err)
	}
	if busyTimeout != timeoutMS {
		return databaseError("verify sqlite busy timeout", errors.New("configured busy timeout is not active"))
	}
	return nil
}

func prepareDatabasePath(config SQLiteConfig) (string, bool, error) {
	root, err := validateDataRoot(config.DataRoot)
	if err != nil {
		return "", false, err
	}
	if config.DatabasePath == "" {
		return "", false, invalidInput("database path is required")
	}
	if strings.IndexByte(config.DatabasePath, 0) >= 0 {
		return "", false, invalidInput("database path contains NUL bytes")
	}
	if config.BusyTimeout < minimumBusyTimeout || config.BusyTimeout > maxBusyTimeout {
		return "", false, invalidInput("busy timeout is outside the supported range")
	}
	if hasTraversal(config.DatabasePath) {
		return "", false, invalidInput("database path contains traversal")
	}

	databasePath := config.DatabasePath
	if !filepath.IsAbs(databasePath) {
		databasePath = filepath.Join(root, databasePath)
	}
	databasePath = filepath.Clean(databasePath)
	relative, err := filepath.Rel(root, databasePath)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", false, invalidInput("database path is outside the private data root")
	}

	if err := rejectSymlinkAncestors(root); err != nil {
		return "", false, err
	}
	if err := ensurePrivateDirectory(root, root); err != nil {
		return "", false, err
	}
	parent := filepath.Dir(databasePath)
	if err := ensurePrivateDirectory(root, parent); err != nil {
		return "", false, err
	}
	if err := rejectSymlinkAncestors(databasePath); err != nil {
		return "", false, err
	}

	info, err := os.Lstat(databasePath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", false, invalidInput("database path is not a regular file")
		}
		if info.Mode().Perm()&0077 != 0 {
			return "", false, invalidInput("database file permissions are broader than 0600")
		}
		return databasePath, false, nil
	}
	if !os.IsNotExist(err) {
		return "", false, databaseError("inspect sqlite database", err)
	}

	file, err := os.OpenFile(databasePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err == nil {
		if closeErr := file.Close(); closeErr != nil {
			_ = os.Remove(databasePath)
			return "", false, databaseError("close sqlite database file", closeErr)
		}
		return databasePath, true, nil
	}
	if !os.IsExist(err) {
		return "", false, databaseError("create sqlite database", err)
	}
	info, statErr := os.Lstat(databasePath)
	if statErr != nil {
		return "", false, databaseError("inspect sqlite database", statErr)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", false, invalidInput("database path is not a private regular file")
	}
	return databasePath, false, nil
}

func cleanupCreatedDatabase(path string) {
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
	_ = os.Remove(path)
}

func validateDataRoot(path string) (string, error) {
	if path == "" {
		return "", invalidInput("data root is required")
	}
	if strings.IndexByte(path, 0) >= 0 {
		return "", invalidInput("data root contains NUL bytes")
	}
	if !filepath.IsAbs(path) {
		return "", invalidInput("data root must be absolute")
	}
	root := filepath.Clean(path)
	if root == string(filepath.Separator) {
		return "", invalidInput("data root must not be the filesystem root")
	}
	return root, nil
}

func ensurePrivateDirectory(root, target string) error {
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return invalidInput("directory is outside the private data root")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return databaseError("create private data root", err)
	}
	if err := validatePrivateDirectory(root); err != nil {
		return err
	}
	current := root
	if relative == "." {
		return nil
	}
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		if err := os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
			return databaseError("create private database directory", err)
		}
		if err := validatePrivateDirectory(current); err != nil {
			return err
		}
	}
	return nil
}

func validatePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return databaseError("inspect private database directory", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return invalidInput("private database path is not a directory")
	}
	if info.Mode().Perm()&0077 != 0 {
		return invalidInput("private database directory permissions are broader than 0700")
	}
	return nil
}

func rejectSymlinkAncestors(path string) error {
	current := filepath.Clean(path)
	for {
		info, err := os.Lstat(current)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return invalidInput("database path contains a symlink component")
		}
		if err != nil && !os.IsNotExist(err) {
			return databaseError("inspect database path", err)
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func hasTraversal(path string) bool {
	for _, component := range strings.FieldsFunc(filepath.ToSlash(path), func(r rune) bool { return r == '/' }) {
		if component == ".." {
			return true
		}
	}
	return false
}

func invalidInput(message string) error {
	return core.NewError(core.InvalidInput, "open sqlite database", message, nil, false)
}

func databaseError(operation string, cause error) error {
	return core.NewError(core.Database, operation, "local database operation failed", cause, false)
}

func contextOrDatabaseError(operation string, cause error) error {
	if errors.Is(cause, context.Canceled) {
		return core.NewError(core.Cancelled, operation, "local database operation cancelled", cause, true)
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		return core.NewError(core.Timeout, operation, "local database operation timed out", cause, true)
	}
	return databaseError(operation, cause)
}

func contextError(operation string, cause error) error {
	return contextOrDatabaseError(operation, cause)
}
