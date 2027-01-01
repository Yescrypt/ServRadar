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
		w.server.logins.Failed = []model.FailedLogins{{IP: ip, Count: count, Last: w.now.Add(-age)}}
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

	// From an inner network there is nothing to look up and nothing to block.
	w.server.ipErr = feeds.ErrNotPublic
	w.server.ipInfo = feeds.IPInfo{}
	if told := attack("10.0.2.2", 500, 0); len(told) != 1 || having(told, "inner network") != 1 || len(w.telegram.last().rows) != 0 {
		t.Errorf("inside: %q", told)
	}
	w.login("root", "192.0.2.10")
	w.told()
	w.server.loginWarnings = []string{collector.WarnLoginsCut}
	if told := attack("192.0.2.10", 500, 0); having(told, "also logged in from this") != 1 || having(told, "not write about this again today") != 1 {
		t.Errorf("the last of the day, who got in: %q", told)
	}
	if told := attack("192.0.2.11", 500, 0); having(told, "guessing") != 0 {
		t.Errorf("over the limit: %q", told)
	}
	w.now = w.now.Add(day)
	w.server.blockErr = blocker.ErrOff
	if told := attack("192.0.2.11", 500, 0); having(told, "guessing") != 1 || having(told, "Nobody has got in") != 0 || having(told, "Blocking is off") != 1 {
		t.Errorf("the next day, not all logins are known: %q", told)
	}
}
