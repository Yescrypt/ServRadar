// This file asks endoflife.date until when each release of the products that we
// recognize gets security fixes. Nothing about the server is sent.
package feeds

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	eolAddress = "https://endoflife.date/api/v1/products/"
	eolPeriod  = 23 * time.Hour // less than a day, see kevPeriod
)

var eolProducts = []string{"ubuntu", "debian", "php", "nodejs", "python", "django",
	"laravel", "postgresql", "mysql", "mariadb", "redis", "nginx"}

// Release is one release line of a product, as it is today.
type Release struct {
	Name   string
	LTS    bool
	Ended  bool      // no more security fixes
	EndsAt time.Time // zero: no date known
	Latest string
}

// Lifecycle of one product. A zero CheckedAt means that nothing is known.
type Lifecycle struct {
	Product   string
	Releases  []Release
	CheckedAt time.Time
}

// eolRelease is what we save. The raw values are kept, because "has it ended"
// must be answered for the day of the question, not of the download.
type eolRelease struct {
	Name    string `json:"name"`
	IsLts   *bool  `json:"isLts"`
	LtsFrom string `json:"ltsFrom"`
	IsEol   *bool  `json:"isEol"`
	EolFrom string `json:"eolFrom"`
	Latest  struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// Lifecycles returns an entry for every product, by its name.
func (f *Feeds) Lifecycles(ctx context.Context) (map[string]Lifecycle, error) {
	all := map[string]Lifecycle{}
	asked, fresh := false, 0
	for _, product := range eolProducts {
		saved, err := f.savedCopy(ctx, "eol:"+product)
		if err != nil {
			return nil, err
		}
		var releases []eolRelease
		if json.Unmarshal(saved.Body, &releases) != nil || len(releases) == 0 {
			saved, releases = store.FeedEntry{Key: saved.Key}, nil
		}
		if f.isFresh(saved, eolPeriod) {
			fresh++
		} else {
			entry, ok, err := f.askProduct(ctx, saved, product)
			if err != nil {
				return nil, err
			}
			if ok {
				asked, fresh, saved = true, fresh+1, entry
				releases = nil // Unmarshal would reuse the old elements
				if err := json.Unmarshal(saved.Body, &releases); err != nil {
					return nil, err
				}
			}
		}
		all[product] = f.lifecycle(product, releases, saved.FetchedAt)
	}
	if asked && fresh == len(eolProducts) {
		return all, f.store.SaveFeeds(ctx, f.updated(SourceEOL))
	}
	return all, nil
}

// askProduct asks for one product and saves a good answer.
func (f *Feeds) askProduct(ctx context.Context, saved store.FeedEntry, product string) (store.FeedEntry, bool, error) {
	entry, ok, err := f.askCopy(ctx, saved, eolAddress+product, func(source io.Reader) ([]byte, error) {
		releases, err := parseEOL(source, product)
		if err != nil {
			return nil, err
		}
		return json.Marshal(releases)
	})
	if err != nil || !ok {
		return saved, false, err
	}
	return entry, true, f.store.SaveFeeds(ctx, entry)
}

func parseEOL(source io.Reader, product string) ([]eolRelease, error) {
	var answer struct {
		Result struct {
			Name     string
			Releases []eolRelease
		}
	}
	if err := json.NewDecoder(source).Decode(&answer); err != nil || answer.Result.Name != product {
		return nil, errContent
	}
	usable := []eolRelease{}
	for _, r := range answer.Result.Releases {
		// Without both values it would look supported, which we do not know.
		if r.Name != "" && (r.IsEol != nil || !parseDay(r.EolFrom).IsZero()) {
			r.Name, r.Latest.Name = model.CleanName(r.Name), model.CleanName(r.Latest.Name)
			usable = append(usable, r)
		}
	}
	if len(usable) == 0 {
		return nil, errContent
	}
	return usable, nil
}

// parseDay returns zero for a missing or unreadable date.
func parseDay(value string) time.Time {
	day, _ := time.Parse(time.DateOnly, value)
	return day
}

func (f *Feeds) lifecycle(product string, saved []eolRelease, checkedAt time.Time) Lifecycle {
	today := f.client.now().UTC().Truncate(24 * time.Hour)
	result := Lifecycle{Product: product, CheckedAt: checkedAt}
	for _, r := range saved {
		release := Release{Name: r.Name, EndsAt: parseDay(r.EolFrom), Latest: r.Latest.Name}
		if release.EndsAt.IsZero() {
			release.Ended = r.IsEol != nil && *r.IsEol
		} else {
			release.Ended = release.EndsAt.Before(today)
		}
		if from := parseDay(r.LtsFrom); from.IsZero() {
			release.LTS = r.IsLts != nil && *r.IsLts
		} else {
			release.LTS = !from.After(today)
		}
		result.Releases = append(result.Releases, release)
	}
	return result
}
