// Package store keeps ServRadar's state in one SQLite database file.
// It creates the file privately, upgrades its schema and sets a damaged file aside.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// DefaultPath is where the installed service keeps its database.
const DefaultPath = "/var/lib/servradar/servradar.db"

// ErrNewerSchema means the database was made by a newer servradar.
var ErrNewerSchema = errors.New("database is from a newer servradar")

// errDamaged means PRAGMA quick_check found a broken database.
var errDamaged = errors.New("database failed quick_check")

//go:embed migrations/*.sql
var migrations embed.FS

// Store is an open database.
type Store struct {
	db          *sql.DB
	CorruptCopy string // where a damaged database was moved, "" when healthy
}

// Open opens the database at path, creating or upgrading it as needed.
func Open(ctx context.Context, path string) (*Store, error) {
	db, err := openDB(ctx, path)
	if err == nil {
		return &Store{db: db}, nil
	}
	if !isDamaged(err) {
		return nil, fmt.Errorf("open database: %w", err)
	}

	copyPath, moveErr := moveAside(path, time.Now())
	if moveErr != nil {
		return nil, fmt.Errorf("move damaged database: %w", errors.Join(moveErr, err))
	}
	slog.Error("database is damaged, moved it and starting a new one", "copy", copyPath, "error", err)

	db, err = openDB(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("create new database: %w", err)
	}
	return &Store{db: db, CorruptCopy: copyPath}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

func openDB(ctx context.Context, path string) (*sql.DB, error) {
	if err := makePrivate(path); err != nil {
		return nil, err
	}
	dsn, err := buildDSN(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: SQLite has one writer anyway, and this avoids "database is locked".
	db.SetMaxOpenConns(1)

	if err := prepare(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// makePrivate creates the file before SQLite does, so it is never readable by others.
// SQLite gives new -wal and -shm files the mode of the main file.
func makePrivate(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		// Chmod also undoes a umask that removed the owner's own bits.
		if err := os.Chmod(name, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// buildDSN escapes the path, so that "?", "#" or "%" in it are not read as URI syntax.
func buildDSN(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	query := url.Values{}
	query.Set("_pragma", "busy_timeout(5000)")
	// Take the write lock at BEGIN, so two processes cannot run the same migration.
	query.Set("_txlock", "immediate")
	u := url.URL{Scheme: "file", Path: abs, RawQuery: query.Encode()}
	return u.String(), nil
}

// prepare checks the database and brings its schema up to date.
func prepare(ctx context.Context, db *sql.DB) error {
	files, err := fs.Glob(migrations, "migrations/*.sql") // sorted by name
	if err != nil {
		return err
	}

	// The version is read first: a newer database must not be written to.
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > len(files) {
		return fmt.Errorf("%w: database version %d, program knows %d", ErrNewerSchema, version, len(files))
	}
	if err := quickCheck(ctx, db); err != nil {
		return err
	}
	// Not in the DSN: WAL is saved in the file itself, and setting it writes to the file.
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil {
		return err
	}
	for i := version; i < len(files); i++ {
		if err := migrate(ctx, db, files[i], i+1); err != nil {
			return fmt.Errorf("migration %s: %w", files[i], err)
		}
	}
	return nil
}

func quickCheck(ctx context.Context, db *sql.DB) error {
	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("%w: %s", errDamaged, result)
	}
	return nil
}

// migrate runs one SQL file and records its number in the same transaction.
func migrate(ctx context.Context, db *sql.DB, file string, number int) error {
	script, err := migrations.ReadFile(file)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit

	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version >= number {
		return nil // another process did it while we waited for the lock
	}
	if _, err := tx.ExecContext(ctx, string(script)); err != nil {
		return err
	}
	// PRAGMA does not accept "?" parameters.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", number)); err != nil {
		return err
	}
	return tx.Commit()
}

// isDamaged is deliberately narrow: busy, permission, disk full and I/O errors
// must never cause a good database to be moved away.
func isDamaged(err error) bool {
	if errors.Is(err, errDamaged) {
		return true
	}
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return false
	}
	code := sqliteErr.Code() & 0xff // drop the extended part of the result code
	return code == sqlite3.SQLITE_CORRUPT || code == sqlite3.SQLITE_NOTADB
}

// moveAside renames the database and its WAL files and returns the new name.
func moveAside(path string, now time.Time) (string, error) {
	target := path + ".corrupt-" + now.UTC().Format("20060102T150405Z")
	// The main file goes last: if we stop halfway, no new database is made next to an old WAL.
	suffixes := []string{"-wal", "-shm", ""}
	for _, suffix := range suffixes {
		// os.Rename would silently replace an earlier copy.
		if _, err := os.Lstat(target + suffix); !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%s already exists or cannot be checked", target+suffix)
		}
	}
	for _, suffix := range suffixes {
		err := os.Rename(path+suffix, target+suffix)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	return target, nil
}
