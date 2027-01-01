package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"
)

// A message is never planned further ahead than this, see NextMessage.
const longestDelay = time.Hour

// ErrNoMessage means that no message is due.
var ErrNoMessage = errors.New("no message is due")

// Message is one that waits to be sent.
type Message struct {
	ID        int64
	Priority  int // the lower, the more urgent
	Payload   string
	Attempts  int
	CreatedAt time.Time
}

// AddMessage puts a message into the queue. While one with the same key waits,
// nothing is added, but it can become more urgent. "" is a key of its own.
func (s *Store) AddMessage(ctx context.Context, now time.Time, key string, priority int, payload string) error {
	if key == "" {
		key = rand.Text()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO outbox (key, priority, payload, created_at, next_try_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET priority = excluded.priority WHERE excluded.priority < priority`,
		key, priority, payload, now.Unix(), now.Unix())
	return err
}

// NextMessage returns the most urgent and oldest message that is due. One that
// is planned later than any delay was made while the clock was wrong. It is due
// too, otherwise an alert could stay silent for years.
func (s *Store) NextMessage(ctx context.Context, now time.Time) (Message, error) {
	var m Message
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, priority, payload, attempts, created_at FROM outbox
		WHERE next_try_at <= ? OR next_try_at > ? ORDER BY priority, id LIMIT 1`,
		now.Unix(), now.Add(longestDelay).Unix()).Scan(&m.ID, &m.Priority, &m.Payload, &m.Attempts, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Message{}, ErrNoMessage
	}
	if err != nil {
		return Message{}, err
	}
	m.CreatedAt = time.Unix(created, 0).UTC()
	return m, nil
}

// DeleteMessage removes a sent or outdated one at once, so that no details
// stay in the database.
func (s *Store) DeleteMessage(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM outbox WHERE id = ?", id)
	return err
}

// DelayMessage counts a failed attempt and says when the next one is.
func (s *Store) DelayMessage(ctx context.Context, id int64, until time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE outbox SET attempts = attempts + 1, next_try_at = ? WHERE id = ?",
		until.Unix(), id)
	return err
}

// RetryMessages makes all messages due, for when Telegram is back.
func (s *Store) RetryMessages(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE outbox SET next_try_at = ?", now.Unix())
	return err
}

// WaitingMessages counts the messages that were not sent yet.
func (s *Store) WaitingMessages(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM outbox").Scan(&count)
	return count, err
}
