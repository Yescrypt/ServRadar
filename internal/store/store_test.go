package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func mustOpen(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func mustExec(t *testing.T, s *Store, query string) {
	t.Helper()
	if _, err := s.db.Exec(query); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func queryString(t *testing.T, s *Store, query string) string {
	t.Helper()
	var value string
	if err := s.db.QueryRow(query).Scan(&value); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return value
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenNewDatabase(t *testing.T) {
	s := mustOpen(t, filepath.Join(t.TempDir(), "s.db"))

	tables := []string{"settings", "findings", "callbacks", "outbox", "feed_cache", "known_ports", "scans"}
	for _, table := range tables {
		got := queryString(t, s, "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = '"+table+"'")
		if got != "1" {
			t.Errorf("table %s is missing", table)
		}
	}
	pragmas := []struct{ name, want string }{
		{"user_version", "1"},
		{"journal_mode", "wal"},
		{"busy_timeout", "5000"},
	}
	for _, p := range pragmas {
		if got := queryString(t, s, "PRAGMA "+p.name); got != p.want {
			t.Errorf("%s = %q, want %q", p.name, got, p.want)
		}
	}
	if s.CorruptCopy != "" {
		t.Errorf("CorruptCopy = %q, want empty", s.CorruptCopy)
	}
}

func TestOpenTwiceKeepsData(t *testing.T) {
	// The odd names check that the path is not read as URI syntax.
	for _, name := range []string{"s.db", "a b?c#d%41.db"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			first := mustOpen(t, path)
			mustExec(t, first, "INSERT INTO settings VALUES ('language', 'uz')")
			first.Close()

			if _, err := os.Stat(path); err != nil {
				t.Fatalf("database is not at the given path: %v", err)
			}
			second := mustOpen(t, path)
			if got := queryString(t, second, "SELECT value FROM settings WHERE key = 'language'"); got != "uz" {
				t.Errorf("language = %q, want uz", got)
			}
			if got := queryString(t, second, "PRAGMA busy_timeout"); got != "5000" {
				t.Errorf("busy_timeout = %q, want 5000", got)
			}
		})
	}
}

func TestNewerSchemaIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	s := mustOpen(t, path)
	mustExec(t, s, "PRAGMA user_version = 99")
	mustExec(t, s, "PRAGMA journal_mode = DELETE") // shows that Open does not switch it back
	s.Close()
	before := mustRead(t, path)

	_, err := Open(context.Background(), path)
	if !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("error = %v, want ErrNewerSchema", err)
	}
	if !bytes.Equal(before, mustRead(t, path)) {
		t.Error("the file was changed")
	}
}

func TestGarbageFileIsMoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	garbage := bytes.Repeat([]byte("not a database "), 1000)
	mustWrite(t, path, garbage)

	s := mustOpen(t, path)
	if s.CorruptCopy == "" {
		t.Fatal("CorruptCopy is empty")
	}
	if !bytes.Equal(mustRead(t, s.CorruptCopy), garbage) {
		t.Error("the copy does not hold the old content")
	}
	mustExec(t, s, "INSERT INTO settings VALUES ('owner', '1')")
}

func TestDamagedPagesWithStaleWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	mustOpen(t, path).Close()

	// Keep the first page (header and version) and destroy the rest.
	data := mustRead(t, path)
	for i := 4096; i < len(data); i++ {
		data[i] = 0xAB
	}
	mustWrite(t, path, data)
	staleWAL := []byte("stale wal")
	mustWrite(t, path+"-wal", staleWAL)

	s := mustOpen(t, path)
	if s.CorruptCopy == "" {
		t.Fatal("CorruptCopy is empty")
	}
	if got := queryString(t, s, "PRAGMA quick_check"); got != "ok" {
		t.Errorf("new database quick_check = %q", got)
	}
	current, err := os.ReadFile(path + "-wal")
	if err == nil && bytes.HasPrefix(current, staleWAL) {
		t.Error("the old WAL is still next to the new database")
	}
}

func TestMoveAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		mustWrite(t, path+suffix, []byte("old"+suffix))
	}

	target, err := moveAside(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := path + ".corrupt-20260102T030405Z"; target != want {
		t.Errorf("target = %q, want %q", target, want)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if got := string(mustRead(t, target+suffix)); got != "old"+suffix {
			t.Errorf("%q holds %q", target+suffix, got)
		}
	}

	// A second damaged file in the same second must not replace the first copy.
	mustWrite(t, path, []byte("newer"))
	if _, err := moveAside(path, now); err == nil {
		t.Fatal("want an error")
	}
	if got := string(mustRead(t, target)); got != "old" {
		t.Errorf("first copy was overwritten: %q", got)
	}
}

func TestPermissionErrorDoesNotMoveFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "s.db")
	mustWrite(t, path, []byte("garbage that would be moved if it could be read"))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}

	_, err := Open(context.Background(), path)
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("error = %v, want permission error", err)
	}
	checkNotMoved(t, path)
}

func checkNotMoved(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err != nil {
		t.Error(err)
	}
	if copies, _ := filepath.Glob(path + ".corrupt-*"); len(copies) > 0 {
		t.Errorf("the file was moved: %v", copies)
	}
}

func TestDatabaseInUseIsNotMoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	first := mustOpen(t, path)
	// Empty the WAL, or its healthy pages would hide the damage.
	mustExec(t, first, "PRAGMA wal_checkpoint(TRUNCATE)")
	garbage := bytes.Repeat([]byte("not a database "), 1000)
	mustWrite(t, path, garbage)

	if s, err := Open(context.Background(), path); err == nil {
		s.Close()
		t.Fatal("want an error while another store is open")
	}
	checkNotMoved(t, path)

	first.Close()
	mustWrite(t, path, garbage)
	if s := mustOpen(t, path); s.CorruptCopy == "" {
		t.Error("not recovered after the other store was closed")
	}
}

func TestForeignFolderIsRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("/ belongs to root")
	}
	if err := checkOwner("/"); err == nil {
		t.Error("a folder of another user was accepted")
	}
}

func TestCheckResult(t *testing.T) {
	cases := []struct {
		result  string
		damaged bool
	}{
		{"Tree 2 page 2: btreeInitPage() returns error code 11", true},
		{"Tree 2 page 3: unable to get the page. error code=11", true},
		{"Tree 2 page 3: unable to get the page. error code=10", false},
		{"Tree 2 page 3: unable to get the page. error code=266", false}, // SQLITE_IOERR_READ
		{"Freelist: failed to get page 7", false},
		{"page 3: unable to get the page. error code=11\npage 4: unable to get the page. error code=10", false},
	}
	for _, c := range cases {
		err := checkResult(c.result)
		if err == nil || isDamaged(err) != c.damaged {
			t.Errorf("%q: error %v, want damaged = %v", c.result, err, c.damaged)
		}
	}
	if err := checkResult("ok"); err != nil {
		t.Error(err)
	}
}

func TestFilesArePrivate(t *testing.T) {
	cases := []struct {
		name     string
		umask    int
		existing bool // a world-readable file is already there
	}{
		{"open umask", 0, false},
		{"strict umask", 0o277, false},
		{"wide existing file", 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.db")
			old := syscall.Umask(c.umask)
			defer syscall.Umask(old)
			if c.existing {
				mustWrite(t, path, nil)
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			s := mustOpen(t, path)
			mustExec(t, s, "INSERT INTO settings VALUES ('owner', '1')")
			for _, suffix := range []string{"", "-wal", "-shm"} {
				info, err := os.Stat(path + suffix)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != 0o600 {
					t.Errorf("mode of %q = %o, want 600", suffix, got)
				}
			}
		})
	}
}

func TestBadValuesAreRejected(t *testing.T) {
	s := mustOpen(t, filepath.Join(t.TempDir(), "s.db"))
	cases := []struct{ name, severity, status string }{
		{"bad status", "red", "done"},
		{"bad severity", "blue", "open"},
		{"snoozed without an end", "red", "snoozed"},
	}
	for _, c := range cases {
		_, err := s.db.Exec(`INSERT INTO findings (fingerprint, kind, severity, project_id, subject,
			data_json, status, first_seen, last_seen) VALUES (?, 'os', ?, '', 'x', '{}', ?, 1, 1)`,
			c.name, c.severity, c.status)
		if err == nil {
			t.Errorf("%s was accepted", c.name)
		}
	}
}
