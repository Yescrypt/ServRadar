// This file asks FIRST for the EPSS score: how likely it is that a CVE will be
// exploited in the next 30 days. Only CVE numbers are sent.
package feeds

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	epssAddress = "https://api.first.org/data/v1/epss?cve="
	epssPeriod  = 23 * time.Hour // less than a day, see kevPeriod
	epssBatch   = 100
)

// Probability of exploitation. Value means nothing when Known is false.
type Probability struct {
	Known     bool
	Value     float64   // 0..1
	CheckedAt time.Time // zero when the source was never asked successfully
}

// EPSS returns an entry for every asked CVE.
func (f *Feeds) EPSS(ctx context.Context, cves []string) (map[string]Probability, error) {
	found := map[string]Probability{}
	ask := []string{}
	for _, cve := range slices.Compact(slices.Sorted(slices.Values(cves))) {
		found[cve] = Probability{}
		if !wholeCVE.MatchString(cve) {
			continue
		}
		saved, err := f.savedCopy(ctx, epssKey(cve))
		if err != nil {
			return nil, err
		}
		var old Probability
		if json.Unmarshal(saved.Body, &old) == nil {
			old.CheckedAt = saved.FetchedAt
			found[cve] = old
			if f.isFresh(saved, epssPeriod) {
				continue
			}
		}
		ask = append(ask, cve)
	}
	return found, f.askEPSS(ctx, ask, found)
}

func epssKey(cve string) string { return "epss:" + cve }

// askEPSS fills found and saves batch by batch, so that what already arrived is
// kept when a later batch fails.
func (f *Feeds) askEPSS(ctx context.Context, ask []string, found map[string]Probability) error {
	done, cancelled := 0, error(nil)
	for batch := range slices.Chunk(ask, epssBatch) {
		var scores map[string]float64
		_, err := f.client.do(ctx, request{address: epssAddress + strings.Join(batch, ","),
			read: func(source io.Reader) (err error) {
				scores, err = parseEPSS(source)
				return err
			}})
		if err != nil {
			// The saved values stay. One bad batch must not stop the others, and
			// when the host is gone, the client answers at once.
			cancelled = ctx.Err()
			continue
		}
		entries := []store.FeedEntry{}
		for _, cve := range batch {
			value, known := scores[cve]
			if !known && found[cve].Known {
				continue // the old value with its age says more than "unknown"
			}
			p := Probability{Known: known, Value: value, CheckedAt: f.checkTime()}
			body, err := json.Marshal(p)
			if err != nil {
				return err
			}
			found[cve] = p
			entries = append(entries, store.FeedEntry{Key: epssKey(cve), Body: body, FetchedAt: p.CheckedAt})
		}
		if done += len(batch); done == len(ask) {
			entries = append(entries, f.updated(SourceEPSS))
		}
		if err := f.store.SaveFeeds(ctx, entries...); err != nil {
			return err
		}
	}
	return cancelled
}

// parseEPSS returns only the usable scores.
func parseEPSS(source io.Reader) (map[string]float64, error) {
	var answer struct {
		Status string
		Data   *[]struct{ CVE, EPSS string }
	}
	if err := json.NewDecoder(source).Decode(&answer); err != nil || answer.Status != "OK" || answer.Data == nil {
		return nil, errContent
	}
	scores := map[string]float64{}
	for _, row := range *answer.Data {
		value, err := strconv.ParseFloat(row.EPSS, 64)
		if err == nil && value >= 0 && value <= 1 { // false for NaN too
			scores[row.CVE] = value
		}
	}
	return scores, nil
}
