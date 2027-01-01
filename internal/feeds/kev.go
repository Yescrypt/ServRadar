// This file reads the CISA list of vulnerabilities that are being exploited now
// (KEV) and holds the helpers that keep a saved copy of a downloaded file.
package feeds

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	kevAddress = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// A bit less than 6 hours: a scan every 6 hours must not find the copy of
	// the scan before still fresh by some seconds.
	kevPeriod = 6*time.Hour - 30*time.Minute
	kevKey    = "kev"
)

// wholeCVE matches a string that is one CVE number and nothing else, so it is
// safe to put into an address.
var wholeCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// Exploited tells about one vulnerability on the list.
type Exploited struct {
	AddedAt    time.Time // zero when the date could not be read
	Ransomware bool
}

// KEV is the list. A zero CheckedAt means that we have no list at all.
type KEV struct {
	CVEs      map[string]Exploited
	CheckedAt time.Time
}

// KEV returns the list, downloading it when the saved copy is too old.
func (f *Feeds) KEV(ctx context.Context) (KEV, error) {
	saved, err := f.savedCopy(ctx, kevKey)
	if err != nil {
		return KEV{}, err
	}
	var list map[string]Exploited
	if json.Unmarshal(saved.Body, &list) != nil || len(list) == 0 {
		saved, list = store.FeedEntry{Key: kevKey}, nil // a damaged copy is no copy
	}
	if f.isFresh(saved, kevPeriod) {
		return KEV{list, saved.FetchedAt}, nil
	}
	fresh, ok, err := f.askCopy(ctx, saved, kevAddress, func(source io.Reader) ([]byte, error) {
		read, err := parseKEV(source)
		// A list that lost a fifth of itself is more likely broken than right.
		if err != nil || len(read)*5 < len(list)*4 {
			return nil, errContent
		}
		return json.Marshal(read)
	})
	if err != nil || !ok {
		return KEV{list, saved.FetchedAt}, err
	}
	list = nil // Unmarshal would add to the old map
	if err := json.Unmarshal(fresh.Body, &list); err != nil {
		return KEV{}, err
	}
	if err := f.store.SaveFeeds(ctx, fresh, f.updated(SourceKEV)); err != nil {
		return KEV{}, err
	}
	return KEV{list, fresh.FetchedAt}, nil
}

func parseKEV(source io.Reader) (map[string]Exploited, error) {
	var file struct {
		Count           int
		Vulnerabilities []struct {
			CveID                      string
			DateAdded                  string
			KnownRansomwareCampaignUse string
		}
	}
	if err := json.NewDecoder(source).Decode(&file); err != nil {
		return nil, errContent
	}
	if file.Count != len(file.Vulnerabilities) {
		return nil, errContent
	}
	list, odd := map[string]Exploited{}, 0
	for _, v := range file.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CveID))
		if !wholeCVE.MatchString(id) {
			odd++
			continue
		}
		added, _ := time.Parse(time.DateOnly, v.DateAdded) // zero when unreadable
		list[id] = Exploited{added, v.KnownRansomwareCampaignUse == "Known"}
	}
	if len(list) == 0 || odd*100 > len(file.Vulnerabilities) {
		return nil, errContent
	}
	return list, nil
}

// checkTime is now, as precise as the database keeps it.
func (f *Feeds) checkTime() time.Time { return f.client.now().UTC().Truncate(time.Second) }

// savedCopy returns an entry with only the Key set when nothing is saved.
func (f *Feeds) savedCopy(ctx context.Context, key string) (store.FeedEntry, error) {
	found, err := f.store.Feeds(ctx, key)
	if entry, ok := found[key]; ok {
		return entry, err
	}
	return store.FeedEntry{Key: key}, err
}

func (f *Feeds) isFresh(entry store.FeedEntry, period time.Duration) bool {
	age := f.client.now().Sub(entry.FetchedAt)
	return !entry.FetchedAt.IsZero() && age >= 0 && age <= period // a negative age: the clock was moved
}

// askCopy asks whether the saved copy is still right. reduce turns a new answer
// into what we keep. ok is false when the source failed. The new entry is not
// saved yet, and the only error is a cancelled ctx.
func (f *Feeds) askCopy(ctx context.Context, saved store.FeedEntry, address string,
	reduce func(io.Reader) ([]byte, error)) (entry store.FeedEntry, ok bool, err error) {
	var body []byte
	result, err := f.client.do(ctx, request{address: address, etag: saved.ETag, read: func(source io.Reader) error {
		var err error
		body, err = reduce(source)
		return err
	}})
	if err != nil {
		return saved, false, ctx.Err()
	}
	if result.unchanged {
		body = saved.Body
	}
	return store.FeedEntry{Key: saved.Key, Body: body, ETag: result.etag, FetchedAt: f.checkTime()}, true, nil
}
