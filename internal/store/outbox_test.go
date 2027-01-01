package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// next returns the payload of the next message, or "" when none is due.
func next(t *testing.T, s *Store, now time.Time) string {
	t.Helper()
	m, err := s.NextMessage(context.Background(), now)
	if errors.Is(err, ErrNoMessage) {
		return ""
	}
	must(t, err)
	return m.Payload
}

// take returns the next message and deletes it.
func take(t *testing.T, s *Store, now time.Time) Message {
	t.Helper()
	m, err := s.NextMessage(context.Background(), now)
	must(t, err)
	must(t, s.DeleteMessage(context.Background(), m.ID))
	return m
}

func waiting(t *testing.T, s *Store) int {
	t.Helper()
	n, err := s.WaitingMessages(context.Background())
	must(t, err)
	return n
}

func TestOutboxOrderAndKeys(t *testing.T) {
	s, ctx, now := findingStore(t), t.Context(), day0
	add := func(key string, priority int, payload string) {
		t.Helper()
		must(t, s.AddMessage(ctx, now, key, priority, payload))
	}
	add("", 5, "first")
	add("", 5, "second") // an empty key is not shared
	add("news", 7, "news")
	add("news", 9, "less urgent")
	add("alert", 3, "alert")
	add("news", 1, "more urgent")
	if n := waiting(t, s); n != 4 {
		t.Fatal(n, "waiting")
	}
	want := []Message{{Priority: 1, Payload: "news"}, {Priority: 3, Payload: "alert"},
		{Priority: 5, Payload: "first"}, {Priority: 5, Payload: "second"}}
	for _, w := range want {
		m := take(t, s, now)
		if m.Payload != w.Payload || m.Priority != w.Priority || m.Attempts != 0 || !m.CreatedAt.Equal(now) {
			t.Errorf("got %+v, want %+v", m, w)
		}
	}
	if _, err := s.NextMessage(ctx, now); !errors.Is(err, ErrNoMessage) {
		t.Error(err)
	}
}

func TestOutboxDelay(t *testing.T) {
	s, ctx, now := findingStore(t), t.Context(), day0
	must(t, s.AddMessage(ctx, now, "a", 1, "a"))
	m, err := s.NextMessage(ctx, now)
	must(t, err)
	must(t, s.DelayMessage(ctx, m.ID, now.Add(longestDelay)))
	if got := next(t, s, now); got != "" {
		t.Error("too early:", got)
	}
	if m, err = s.NextMessage(ctx, now.Add(longestDelay)); err != nil || m.Attempts != 1 {
		t.Error(m, err)
	}
	must(t, s.RetryMessages(ctx, now))
	if got := next(t, s, now); got != "a" {
		t.Error("no retry:", got)
	}
	// The clock was years ahead when the delay was set.
	must(t, s.DelayMessage(ctx, m.ID, now.AddDate(3, 0, 0)))
	if got := next(t, s, now); got != "a" {
		t.Error("silent for years:", got)
	}
}

func TestForgetToldEmptiesOutbox(t *testing.T) {
	s, ctx := findingStore(t), t.Context()
	must(t, s.AddMessage(ctx, day0, "a", 1, "a"))
	must(t, s.ForgetTold(ctx))
	if n := waiting(t, s); n != 0 {
		t.Error(n, "waiting")
	}
}

func TestSolvedSince(t *testing.T) {
	s, ctx := findingStore(t), t.Context()
	solved := func(day, want int) {
		t.Helper()
		n, err := s.SolvedSince(ctx, day0.AddDate(0, 0, day))
		if err != nil || n != want {
			t.Errorf("since day %d: %d, want %d (%v)", day, n, want, err)
		}
	}
	red, yellow, grey := finding("r", model.Red), finding("y", model.Yellow), finding("g", model.Grey)
	scan(t, s, 1, red, yellow, grey)
	solved(0, 0)
	scan(t, s, 2, yellow) // red and grey are solved
	scan(t, s, 5)         // yellow is solved
	solved(0, 2)
	solved(2, 2)
	solved(3, 1)
	solved(6, 0)
	scan(t, s, 7, red) // it is back
	solved(0, 1)
	if got := queryString(t, s, "SELECT count(*) FROM findings WHERE fingerprint = 'r' AND resolved_at IS NULL"); got != "1" {
		t.Error("resolved_at of a returned finding was kept")
	}
}

func TestUpgradeFrom001(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.db")
	first, err := migrations.ReadFile("migrations/001_init.sql")
	must(t, err)
	db, err := sql.Open("sqlite", path)
	must(t, err)
	for _, query := range []string{string(first), "PRAGMA user_version = 1",
		`INSERT INTO findings (fingerprint, kind, severity, project_id, subject, data_json, status, first_seen, last_seen)
		VALUES ('old', 'package', 'red', 'p1', 'x', '{}', 'open', 1, 1)`} {
		_, err := db.Exec(query)
		must(t, err)
	}
	must(t, db.Close())

	s := mustOpen(t, path)
	if s.CorruptCopy != "" {
		t.Fatal("moved aside:", s.CorruptCopy)
	}
	if got := queryString(t, s, "PRAGMA user_version"); got != "2" {
		t.Error("user_version", got)
	}
	if got := queryString(t, s, "SELECT fingerprint FROM findings WHERE resolved_at IS NULL"); got != "old" {
		t.Error("the finding was lost:", got)
	}
	must(t, s.AddMessage(t.Context(), day0, "a", 1, "a"))
}
