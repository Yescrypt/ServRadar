package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SetMessage remembers which message tells about a finding, 0 for none.
func (s *Store) SetMessage(ctx context.Context, fingerprint string, messageID int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE findings SET message_id = ? WHERE fingerprint = ?",
		sql.NullInt64{Int64: messageID, Valid: messageID != 0}, fingerprint)
	return err
}

// Message returns the message of a finding, or 0.
func (s *Store) Message(ctx context.Context, fingerprint string) (int64, error) {
	id := sql.NullInt64{}
	err := s.db.QueryRowContext(ctx, "SELECT message_id FROM findings WHERE fingerprint = ?", fingerprint).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id.Int64, err
}

// SolvedMessages returns the solved findings that still have a message with
// all details in the chat, and the ID of that message by fingerprint.
func (s *Store) SolvedMessages(ctx context.Context) ([]StoredFinding, map[string]int64, error) {
	found, err := scanRows(s.db.QueryContext(ctx, selectFindings+" WHERE status = 'resolved' AND message_id IS NOT NULL"))
	if err != nil {
		return nil, nil, err
	}
	list, messages := []StoredFinding{}, map[string]int64{}
	for fingerprint, r := range found {
		// Also when the data is unreadable: the message has to go all the same.
		f := r.stored()
		f.Fingerprint = fingerprint
		if messages[fingerprint], err = s.Message(ctx, fingerprint); err != nil {
			return nil, nil, err
		}
		list = append(list, f)
	}
	return list, messages, nil
}

// ShowFinding takes back "ignore". The owner has just seen it in the list, so
// it is not told again as something new.
func (s *Store) ShowFinding(ctx context.Context, fingerprint string) error {
	return s.setStatus(ctx, fingerprint, statusOpen, sql.NullInt64{})
}

// Finding returns one finding that is not solved, or ErrNoFinding.
func (s *Store) Finding(ctx context.Context, fingerprint string) (StoredFinding, error) {
	rows, err := scanRows(s.db.QueryContext(ctx, selectFindings+" WHERE fingerprint = ? AND status <> 'resolved'", fingerprint))
	if err != nil {
		return StoredFinding{}, err
	}
	r, ok := rows[fingerprint]
	if !ok || r.dataErr != nil {
		return StoredFinding{}, ErrNoFinding
	}
	return r.stored(), nil
}

// WakeSnoozed opens the findings whose time is over, so that the owner is
// reminded also when no scan runs. It returns their fingerprints, sorted.
func (s *Store) WakeSnoozed(ctx context.Context, now time.Time) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // does nothing after Commit
	woken, err := wakeSnoozed(ctx, tx, now)
	if err != nil {
		return nil, err
	}
	return woken, tx.Commit()
}

// ForgetMessages is for a new bot. It counts its messages anew, so an old number
// would be another message now, perhaps an open urgent one.
func (s *Store) ForgetMessages(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "UPDATE findings SET message_id = NULL")
	return err
}

// ForgetTold is for a new owner, who has seen nothing yet. The messages of the
// old one cannot be changed any more, what they have hidden is shown again, and what still waits was meant for them.
func (s *Store) ForgetTold(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET notified_severity = NULL, message_id = NULL,
		status = CASE status WHEN ? THEN status ELSE ? END, snoozed_until = NULL`, statusResolved, statusOpen); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM outbox"); err != nil {
		return err
	}
	return tx.Commit()
}
