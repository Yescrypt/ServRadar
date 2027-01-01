package schedule

import (
	"math"
	"testing"
	"time"
	_ "time/tzdata"
)

func zone(t *testing.T, name string) *time.Location {
	t.Helper()
	z, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestThreeWeeksOff(t *testing.T) {
	tashkent := zone(t, "Asia/Tashkent")
	now := time.Date(2026, 3, 25, 15, 0, 0, 0, tashkent)
	last := now.AddDate(0, 0, -21)
	sent := 0
	for range 10 {
		if Due(last, Latest(now, "09:00", tashkent, On("monday"))) {
			sent, last = sent+1, now
		}
		now = now.Add(time.Minute)
	}
	if sent != 1 {
		t.Error("sent", sent)
	}
}

func TestClockChangeDays(t *testing.T) {
	days := map[string][]time.Time{
		"Europe/Berlin":    {time.Date(2026, 3, 29, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)},
		"America/New_York": {time.Date(2026, 3, 8, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)},
	}
	for name, list := range days {
		z := zone(t, name)
		for _, day := range list {
			year, month, date := day.Date()
			now := time.Date(year, month, date, 0, 0, 0, 0, z)
			end := time.Date(year, month, date+1, 0, 0, 0, 0, z)
			last, sent := now, 0
			for ; now.Before(end); now = now.Add(time.Minute) {
				if Due(last, Latest(now, "02:30", z, EveryDay)) {
					sent, last = sent+1, now
				}
			}
			if sent != 1 {
				t.Error(name, day.Format(time.DateOnly), "sent", sent)
			}
		}
	}
}

func TestLatest(t *testing.T) {
	tashkent := zone(t, "Asia/Tashkent")
	at := func(month time.Month, day, hour, minute int) time.Time {
		return time.Date(2026, month, day, hour, minute, 0, 0, tashkent)
	}
	cases := []struct {
		name      string
		now, want time.Time
		fits      func(time.Time) bool
	}{
		{"monday exactly", at(3, 23, 9, 0), at(3, 23, 9, 0), On("monday")},
		{"monday too early", at(3, 23, 8, 59), at(3, 16, 9, 0), On("monday")},
		{"given in UTC", at(3, 23, 9, 0).UTC(), at(3, 23, 9, 0), On("monday")},
		{"first of month", at(3, 31, 12, 0), at(3, 1, 9, 0), FirstOfMonth},
		{"before the first", at(3, 1, 8, 0), at(2, 1, 9, 0), FirstOfMonth},
		{"no such day", at(3, 31, 12, 0), time.Time{}, On("someday")},
	}
	for _, c := range cases {
		if got := Latest(c.now, "09:00", tashkent, c.fits); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if Due(time.Time{}, time.Time{}) {
		t.Error("nothing is due without a moment")
	}
}

func TestNext(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for random, want := range map[float64]time.Duration{0: 10 * time.Hour, 0.5: 10*time.Hour + 30*time.Minute, 1: 11 * time.Hour} {
		if got := Next(now, 10*time.Hour, random).Sub(now); got != want {
			t.Error(random, got, "want", want)
		}
	}
}

func TestBackoff(t *testing.T) {
	cases := map[int]time.Duration{0: time.Minute, 1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute,
		6: 32 * time.Minute, 7: time.Hour, 100: time.Hour, math.MaxInt: time.Hour}
	for attempts, want := range cases {
		if got := Backoff(attempts); got != want {
			t.Error(attempts, got, "want", want)
		}
	}
}
