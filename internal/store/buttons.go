package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"
)

// Buttons in old messages stay pressable for ever, so they are forgotten at
// some time and then count as outdated.
const keepButtons = 90 * 24 * time.Hour

// ErrOldButton means that a button is unknown, forgotten or was used.
var ErrOldButton = errors.New("the button is outdated")

// Button is what a button in a message does. Telegram only gets the random ID.
type Button struct {
	Fingerprint string // of the finding, or ""
	Action      string
}

// AddButtons saves buttons and returns their IDs in the same order.
func (s *Store) AddButtons(ctx context.Context, now time.Time, buttons ...Button) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // does nothing after Commit
	if _, err := tx.ExecContext(ctx, "DELETE FROM callbacks WHERE created_at < ?", now.Add(-keepButtons).Unix()); err != nil {
		return nil, err
	}
	ids := []string{}
	for _, b := range buttons {
		id := rand.Text() // 26 characters, Telegram allows 64 bytes
		_, err := tx.ExecContext(ctx, "INSERT INTO callbacks (id, fingerprint, action, created_at) VALUES (?, ?, ?, ?)",
			id, b.Fingerprint, b.Action, now.Unix())
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, tx.Commit()
}

// FindButton returns a button that was not used.
func (s *Store) FindButton(ctx context.Context, id string) (Button, error) {
	b := Button{}
	err := s.db.QueryRowContext(ctx, "SELECT fingerprint, action FROM callbacks WHERE id = ? AND used_at IS NULL", id).
		Scan(&b.Fingerprint, &b.Action)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrOldButton
	}
	return b, err
}

// UseButton lets only one press through: a finger is quicker than the network.
func (s *Store) UseButton(ctx context.Context, id string, now time.Time) error {
	result, err := s.db.ExecContext(ctx, "UPDATE callbacks SET used_at = ? WHERE id = ? AND used_at IS NULL", now.Unix(), id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return ErrOldButton
	}
	return err
}
