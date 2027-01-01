package bot

import (
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestAttackIsTold(t *testing.T) {
	w := linked(t, "en")
	w.server.ipInfo = feeds.IPInfo{Country: "NL", City: "Amsterdam", Point: "52.37,4.89", Provider: "X"}
	attack := func(ip string, count int, age time.Duration) []string {
		w.server.logins.Failed = []model.FailedLogins{{IP: ip, Count: count, Passwords: count, Last: w.now.Add(-age)}}
		w.server.logins.Guesses, w.server.logins.Guessers = count, 1
		return w.told()
	}
	if told := attack("192.0.2.9", attackTries-1, 0); len(told) != 0 {
		t.Errorf("a few mistakes: %q", told)
	}
	if told := attack("192.0.2.9", 500, time.Hour); len(told) != 0 {
		t.Errorf("it has ended: %q", told)
	}
	told := attack("192.0.2.9", 500, 0)
	if len(told) != 1 || having(told, "guessing SSH passwords") != 1 || having(told, "<b>500</b>") != 1 || having(told, "Amsterdam") != 1 || having(told, "Nobody has got in") != 1 {
		t.Fatalf("told: %q", told)
	}
	links := ""
	for _, row := range w.telegram.last().rows {
		for _, button := range row {
			links += button.Text + button.URL + " "
		}
	}
	for _, want := range []string{"maps?q=52.37,4.89", "whois/192.0.2.9", "shodan.io/host/192.0.2.9", "abuseipdb.com/check/192.0.2.9", "⛔ Block"} {
		if !strings.Contains(links, want) {
			t.Errorf("no %s in %s", want, links)
		}
	}
	w.restarted()
	if told := attack("192.0.2.9", 600, 0); len(told) != 0 {
		t.Errorf("told twice: %q", told)
	}

	if told := attack("10.0.2.2", 500, 0); len(told) != 0 {
		t.Errorf("another one just after the first: %q", told)
	}
	w.now = w.now.Add(attackApart)

	// From an inner network there is nothing to look up and nothing to block.
	w.server.ipErr = feeds.ErrNotPublic
	w.server.ipInfo = feeds.IPInfo{}
	if told := attack("10.0.2.2", 500, 0); len(told) != 1 || having(told, "inner network") != 1 || len(w.telegram.last().rows) != 0 {
		t.Errorf("inside: %q", told)
	}
	w.now = w.now.Add(attackApart)
	w.login("root", "192.0.2.10")
	w.told()
	w.server.loginWarnings = []string{collector.WarnLoginsCut}
	if told := attack("192.0.2.10", 500, 0); having(told, "also logged in from this") != 1 || having(told, "not write about this again today") != 1 {
		t.Errorf("the last of the day, who got in: %q", told)
	}
	w.now = w.now.Add(attackApart)
	if told := attack("192.0.2.11", 500, 0); having(told, "guessing") != 0 {
		t.Errorf("over the limit: %q", told)
	}
	w.now = w.now.Add(day)
	w.server.blockErr = blocker.ErrOff
	if told := attack("192.0.2.11", 500, 0); having(told, "guessing") != 1 || having(told, "Nobody has got in") != 0 || having(told, "Blocking is off") != 1 {
		t.Errorf("the next day, not all logins are known: %q", told)
	}
}

// A few addresses, each of them below the limit for one, and above it together.
func TestSmallCrowdIsTold(t *testing.T) {
	w := linked(t, "en")
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		w.server.logins.Failed = append(w.server.logins.Failed, model.FailedLogins{IP: ip, Count: 25, Passwords: 25, Last: w.now})
	}
	w.server.logins.Guesses, w.server.logins.Guessers = 100, 4
	if told := append(w.told(), w.told()...); having(told, "from 4 addresses") != 1 || len(told) != 1 {
		t.Errorf("%q", told)
	}
}

// What happens every day is no news, but more than that is.
func TestUsualAttacksAreQuiet(t *testing.T) {
	w := linked(t, "en")
	attack := func(ip string, guesses, guessers int) int {
		w.server.logins.Failed = []model.FailedLogins{{IP: ip, Count: 100, Passwords: 100, Last: w.now}, {IP: "192.0.2.99", Count: 9, Passwords: 9}}
		w.server.logins.Guesses, w.server.logins.Guessers = guesses, guessers
		return having(w.told(), "guessing SSH passwords")
	}
	for i := range usualDays - 1 { // with the third day it is usual
		if told := attack("192.0.2.9", 2000, 40); told != 1 { // all of them in one message
			t.Errorf("day %d: told %d times", i, told)
		}
		w.data(w.telegram.last(), "192.0.2.99")
		if told := attack("192.0.2.8", 2000, 40); told != 0 {
			t.Errorf("day %d: another one of the crowd was told", i)
		}
		w.now = w.now.Add(day)
	}
	w.restarted()
	if attack("192.0.2.7", 2500, 50) != 0 {
		t.Error("a usual day was told")
	}
	if attack("192.0.2.7", 2500, 200) != 1 {
		t.Error("far more addresses were not told")
	}
	w.now = w.now.Add(day)
	if attack("192.0.2.6", 9000, 50) != 1 {
		t.Error("far more tries were not told")
	}
	letter, err := w.writeWeekly(t.Context())
	if err != nil || !strings.Contains(letter.text, "up to 50 addresses") {
		t.Errorf("weekly: %+v %v", letter, err)
	}
	w.server.logins.Failed = make([]model.FailedLogins, 7)
	w.write(owner, "/who")
	w.contains(w.telegram.last(), "9000 wrong passwords from 50 addresses")
}

func TestHarmlessTriesAreNotTold(t *testing.T) {
	w := linked(t, "en")
	w.server.logins.Failed = []model.FailedLogins{{IP: "192.0.2.9", Count: 500, Last: w.now}} // a program with an old key
	if told := w.told(); len(told) != 0 {
		t.Errorf("no password was tried: %q", told)
	}
	w.server.passwordsOff = true
	w.server.logins.Failed[0].Passwords, w.server.logins.Failed[0].Last = 500, w.now
	if told := w.told(); len(told) != 0 {
		t.Errorf("no password is let in: %q", told)
	}
	w.server.passwordsOff = false
	w.now = w.now.Add(askOffEach)
	w.server.logins.Failed[0].Last = w.now
	if told := w.told(); having(told, "guessing") != 1 {
		t.Errorf("passwords were switched on again: %q", told)
	}
}

// Somebody with the right key has not guessed a password.
func TestLoginNotes(t *testing.T) {
	w := linked(t, "en")
	w.login("root", "192.0.2.1")
	w.told()
	w.server.logins.Failed = []model.FailedLogins{{IP: "192.0.2.2", Count: 9, Passwords: 9}, {IP: "10.0.2.2", Count: 9, Passwords: 9}}
	w.login("root", "192.0.2.2")
	w.server.logins.Accepted[0].Method = "publickey"
	if told := w.told(); len(told) != 1 || having(told, "🔴") != 0 || having(told, "9 wrong passwords today, but") != 1 {
		t.Errorf("a key: %q", told)
	}
	w.login("root", "10.0.2.2")
	if told := w.told(); len(told) != 1 || having(told, "🔴") != 1 || having(told, "inner network") != 1 {
		t.Errorf("inside: %q", told)
	}
	w.server.logins.Guesses = 700
	w.login("root", "192.0.2.3")
	if told := w.told(); len(told) != 1 || having(told, "tried 700 times") != 1 {
		t.Errorf("guessed from many addresses: %q", told)
	}
}

func TestDeviceIsShown(t *testing.T) {
	w := linked(t, "en")
	for _, kind := range []string{"", "router", "camera", "nas", "iot", "windows", "server"} {
		for _, via := range []string{"", "tor", "vpn", "scanner"} {
			lines := w.deviceLines(feeds.Device{Asked: true, Seen: true, Kind: kind, Via: via, Ports: "22, 80", Holes: 3})
			w.telegram.check(strings.Join(lines, "\n"), nil)
		}
	}
	if lines := w.placeLines(feeds.IPInfo{}, nil); len(lines) != 1 {
		t.Errorf("switched off: %q", lines)
	}
	w.server.ipInfo.Device = feeds.Device{Asked: true}
	w.write(owner, "/ip 192.0.2.1")
	w.contains(w.telegram.last(), "Shodan has not seen it", "does not answer")
}

// An address that changes every day, or a program in the cloud, with a key.
func TestKeyFromManyPlaces(t *testing.T) {
	w := linked(t, "en")
	come := func(ip, method string) []string {
		w.login("root", ip)
		w.server.logins.Accepted[0].Method = method
		return w.told()
	}
	come("198.51.1.1", "publickey")
	if told := come("198.51.200.7", "publickey"); len(told) != 0 {
		t.Errorf("the same provider: %q", told)
	}
	if told := come("198.51.200.7", "password"); len(told) != 1 { // the key from there was not told
		t.Errorf("with a password it is always news: %q", told)
	}
	w.now = w.now.Add(day)
	for i := range roamsFrom - 1 {
		if told := come([]string{"100.1.0.1", "101.1.0.1", "102.1.0.1", "103.1.0.1"}[i], "publickey"); len(told) != 1 {
			t.Errorf("place %d: %q", i, told)
		}
	}
	w.now = w.now.Add(day)
	if told := come("107.1.0.1", "password"); len(told) != 1 {
		t.Errorf("a password: %q", told)
	}
	if told := come("104.1.0.1", "publickey"); having(told, "first new one") != 1 {
		t.Errorf("the first of the day: %q", told)
	}
	if told := come("105.1.0.1", "publickey"); len(told) != 0 {
		t.Errorf("the second of the day: %q", told)
	}
	if told := come("106.1.0.1", "password"); len(told) != 1 {
		t.Errorf("a password from a new place: %q", told)
	}
	w.login("root", "106.1.200.1")
	w.server.logins.Accepted[0].Method, w.server.logins.Accepted[0].Unverified = "publickey", true
	if told := w.told(); len(told) != 1 {
		t.Errorf("not sure that it is from sshd: %q", told)
	}
}
