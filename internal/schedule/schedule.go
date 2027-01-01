// Package schedule does the time arithmetic of regular messages and checks.
// It has no clock and no database: the time is always given to it.
package schedule

import (
	"strings"
	"time"
)

const (
	lookBack     = 40 // days, more than the longest month
	firstBackoff = time.Minute
	maxBackoff   = time.Hour
)

// Latest returns the last moment up to now that was at clock ("HH:MM") in zone
// on a day that fits, or zero when there is none.
func Latest(now time.Time, clock string, zone *time.Location, fits func(day time.Time) bool) time.Time {
	at, _ := time.Parse("15:04", clock) // the caller has checked it
	year, month, today := now.In(zone).Date()
	for back := range lookBack + 1 {
		// Calendar days, because a day with a clock change has not 24 hours.
		// Noon exists on every such day, midnight does not in every zone.
		day := time.Date(year, month, today-back, 12, 0, 0, 0, zone)
		if !fits(day) {
			continue
		}
		moment := time.Date(year, month, today-back, at.Hour(), at.Minute(), 0, 0, zone)
		if !moment.After(now) {
			return moment
		}
	}
	return time.Time{}
}

// EveryDay fits all days.
func EveryDay(time.Time) bool { return true }

// On fits one day of the week, named in lower case like "monday".
func On(weekday string) func(time.Time) bool {
	return func(day time.Time) bool { return strings.ToLower(day.Weekday().String()) == weekday }
}

// FirstOfMonth fits the first day of a month.
func FirstOfMonth(day time.Time) bool { return day.Day() == 1 }

// Due tells whether the message of moment must go out. Only the latest moment
// is asked about, so after weeks without running one message is sent, not many.
func Due(last, moment time.Time) bool {
	return !moment.IsZero() && moment.After(last)
}

// Next plans the following run. random (0 to 1) spreads the servers over 10% of
// every. It is only later: the feed cache is kept a bit less than every, so an
// earlier run would find it still fresh.
func Next(now time.Time, every time.Duration, random float64) time.Time {
	return now.Add(every + time.Duration(random*0.1*float64(every)))
}

// Backoff is the pause after the given number of failures: 1, 2, 4 ... minutes.
func Backoff(attempts int) time.Duration {
	pause := firstBackoff
	// Stopping at the limit keeps a large number from overflowing.
	for i := 1; i < attempts && pause < maxBackoff; i++ {
		pause *= 2
	}
	return min(pause, maxBackoff)
}
