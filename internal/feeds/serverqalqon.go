// This file asks GitHub which versions of our own program were released.
// Nothing about the server is sent.
package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	ownAddress = "https://api.github.com/repos/Yescrypt/ServerQalqon/releases?per_page=30"
	ownPeriod  = 23 * time.Hour // less than a day, see kevPeriod
	ownKey     = "own-releases"
)

// ownTag keeps everything but a plain version out of the messages.
var ownTag = regexp.MustCompile(`^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)

var errNoReleases = errors.New("the list of releases could not be read")

// OwnRelease is one published version of this program.
type OwnRelease struct {
	Version  string // without "v"
	Security bool
}

// OwnReleases returns the versions, newest first as GitHub lists them.
func (f *Feeds) OwnReleases(ctx context.Context) ([]OwnRelease, error) {
	saved, err := f.savedCopy(ctx, ownKey)
	if err != nil {
		return nil, err
	}
	var list []OwnRelease
	if json.Unmarshal(saved.Body, &list) != nil {
		saved, list = store.FeedEntry{Key: ownKey}, nil // a damaged copy is no copy
	}
	if f.isFresh(saved, ownPeriod) {
		return list, nil
	}
	fresh, ok, err := f.askCopy(ctx, saved, ownAddress, func(source io.Reader) ([]byte, error) {
		read, err := parseOwnReleases(source)
		if err != nil {
			return nil, err
		}
		if len(read) == 0 && len(list) > 0 {
			return nil, errContent // else an urgent update of ServerQalqon would be "solved"
		}
		return json.Marshal(read)
	})
	if err == nil && !ok && saved.FetchedAt.IsZero() {
		// An empty list would say that this version is the newest one.
		err = errNoReleases
	}
	if err != nil || !ok {
		return list, err
	}
	list = nil // Unmarshal would reuse the old elements
	if err := json.Unmarshal(fresh.Body, &list); err != nil {
		return nil, err
	}
	return list, f.store.SaveFeeds(ctx, fresh)
}

func parseOwnReleases(source io.Reader) ([]OwnRelease, error) {
	var releases []struct {
		TagName    string `json:"tag_name"`
		Name       string `json:"name"`
		Body       string `json:"body"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.NewDecoder(source).Decode(&releases); err != nil {
		return nil, errContent
	}
	list := []OwnRelease{}
	for _, r := range releases {
		if r.Draft || r.Prerelease || !ownTag.MatchString(r.TagName) {
			continue
		}
		text := strings.ToLower(r.Name + "\n" + r.Body)
		list = append(list, OwnRelease{strings.TrimPrefix(r.TagName, "v"), strings.Contains(text, "[security]")})
	}
	return list, nil
}
