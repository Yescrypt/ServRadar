package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestFeeds(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old, now := time.Unix(1000, 0).UTC(), time.Unix(2000, 0).UTC()
	if err := s.SaveFeeds(ctx, FeedEntry{Key: "a", Body: []byte("1"), ETag: "x", FetchedAt: old}, FeedEntry{Key: "b", FetchedAt: old}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFeeds(ctx, FeedEntry{Key: "a", Body: []byte("2"), FetchedAt: now}); err != nil {
		t.Fatal(err)
	}
	found, err := s.Feeds(ctx, "a", "b", "none")
	if err != nil || len(found) != 2 {
		t.Fatalf("%v %v", found, err)
	}
	if a := found["a"]; string(a.Body) != "2" || a.ETag != "" || !a.FetchedAt.Equal(now) || a.Key != "a" {
		t.Errorf("got %+v", a)
	}
	if err := s.PruneFeeds(ctx, now); err != nil {
		t.Fatal(err)
	}
	if found, err := s.Feeds(ctx, "a", "b"); err != nil || len(found) != 1 {
		t.Errorf("after pruning: %v %v", found, err)
	}
}
