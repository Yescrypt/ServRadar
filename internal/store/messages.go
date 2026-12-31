package store

import (
	"context"
	"database/sql"
	"errors"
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
