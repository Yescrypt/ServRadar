package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// FeedEntry is one saved answer of an outside source.
type FeedEntry struct {
	Key       string
	Body      []byte
	ETag      string
	FetchedAt time.Time // when the source last confirmed it
}

// Feeds returns the saved entries. Unknown keys are missing in the result.
func (s *Store) Feeds(ctx context.Context, keys ...string) (map[string]FeedEntry, error) {
	found := map[string]FeedEntry{}
	query, err := s.db.PrepareContext(ctx, "SELECT body, etag, fetched_at FROM feed_cache WHERE key = ?")
	if err != nil {
		return nil, err
	}
	defer query.Close()
	for _, key := range keys {
		entry, seconds := FeedEntry{Key: key}, int64(0)
		err := query.QueryRowContext(ctx, key).Scan(&entry.Body, &entry.ETag, &seconds)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		entry.FetchedAt = time.Unix(seconds, 0).UTC()
		found[key] = entry
	}
	return found, nil
}

// SaveFeeds writes all entries or none of them.
func (s *Store) SaveFeeds(ctx context.Context, entries ...FeedEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit
	insert, err := tx.PrepareContext(ctx, `INSERT INTO feed_cache (key, body, etag, fetched_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET body = excluded.body, etag = excluded.etag, fetched_at = excluded.fetched_at`)
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, entry := range entries {
		body := entry.Body
		if body == nil {
			body = []byte{} // the column refuses NULL
		}
		if _, err := insert.ExecContext(ctx, entry.Key, body, entry.ETag, entry.FetchedAt.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneFeeds deletes entries that no source has confirmed since the given time,
// such as those of packages that were removed long ago. The list of attacked
// vulnerabilities stays: an old one is better than none.
func (s *Store) PruneFeeds(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM feed_cache WHERE fetched_at < ? AND key <> 'kev'", before.Unix())
	return err
}
