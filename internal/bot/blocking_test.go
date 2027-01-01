package bot

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/collector"
)

// lastBlock is what the blocker was asked to change last.
func (w *world) lastBlock() blocker.Request {
	w.t.Helper()
	w.work.Wait()
	asked := slices.DeleteFunc(slices.Clone(w.server.blockAsked), func(r blocker.Request) bool { return r.Op == blocker.OpList })
	if len(asked) == 0 {
		return blocker.Request{}
	}
	return asked[len(asked)-1]
}

func TestBlockAnAddress(t *testing.T) {
	w := linked(t, "en")
	w.write(owner, "/ip 203.0.113.5")
	w.work.Wait()
	w.tap(w.telegram.last(), "⛔ Block")
	w.work.Wait()
	question := w.telegram.last()
	if got := w.lastBlock(); got.Op != "" {
		t.Fatalf("blocked without a question: %+v", got)
	}
	if strings.Contains(question.text, "logged in") {
		t.Errorf("a warning without a login: %s", question.text)
	}
	w.server.lists.Blocked = []blocker.Block{{IP: "203.0.113.5", Until: w.now.Add(time.Hour)}}
	w.tap(question, "1 day")
	if got := w.lastBlock(); got != (blocker.Request{Op: "block", IP: "203.0.113.5", For: "day"}) {
		t.Errorf("asked %+v", got)
	}
	w.contains(w.telegram.last(), "203.0.113.5</code> is blocked until", "sudo ss -K dst 203.0.113.5")
	w.tap(w.telegram.last(), "Unblock")
	if got := w.lastBlock(); got != (blocker.Request{Op: "unblock", IP: "203.0.113.5"}) {
		t.Errorf("asked %+v", got)
	}

	w.write(owner, "/ip 203.0.113.5")
	w.work.Wait()
	w.contains(w.telegram.last(), "Blocked until")
}

// The address may be that of the owner.
func TestBlockWarnsAboutALogin(t *testing.T) {
	w := linked(t, "en")
	w.login("root", "2001:db8:5:6::7")
	ask := func(ip string) sent {
		w.write(owner, "/ip "+ip)
		w.work.Wait()
		w.tap(w.telegram.last(), "⛔ Block")
		w.work.Wait()
		return w.telegram.last()
	}
	w.contains(ask("2001:db8:5:6::99"), "2001:db8:5:6::/64", "has logged in from this address")
	w.server.loginWarnings = []string{collector.WarnLoginsCut}
	w.contains(ask("203.0.113.5"), "could not check")
}

func TestBlocksList(t *testing.T) {
	w := linked(t, "en")
	w.server.lists = blocker.Lists{Pinned: []string{"198.51.100.7"}, Allowed: []string{"203.0.113.9"}}
	for range blocksShown + 3 {
		w.server.lists.Blocked = append(w.server.lists.Blocked, blocker.Block{IP: "2001:db8:5:6::/64", Until: w.now})
	}
	w.write(owner, "/blocks")
	list := w.telegram.last()
	w.contains(list, "198.51.100.7</code> 📌", "203.0.113.9", "3", "fail2ban-client unban")
	w.tap(list, "Take 203.0.113.9")
	if got := w.lastBlock(); got != (blocker.Request{Op: "disallow", IP: "203.0.113.9"}) {
		t.Errorf("asked %+v", got)
	}
	w.tap(list, "Unblock")
	if got := w.lastBlock(); got != (blocker.Request{Op: "unblock", IP: "2001:db8:5:6::"}) {
		t.Errorf("asked %+v", got)
	}
	for ip, want := range map[string]string{"198.51.100.7": "only be changed at the server", "203.0.113.9": "on your list"} {
		w.write(owner, "/ip "+ip)
		w.work.Wait()
		w.contains(w.telegram.last(), want)
		for _, row := range w.telegram.last().rows {
			if strings.Contains(row[0].Text, "⛔") {
				t.Errorf("%s has a button to block it", ip)
			}
		}
	}
}

func TestBlockingIsOff(t *testing.T) {
	w := linked(t, "uz")
	w.server.blockErr = blocker.ErrOff
	w.write(owner, "/blok")
	w.contains(w.telegram.last(), "Bloklash o'chiq", "--blocking on")
	w.write(owner, "/ip 203.0.113.5")
	w.work.Wait()
	w.contains(w.telegram.last(), "Bloklash o'chiq")
	if len(w.telegram.last().rows) != 0 {
		t.Error("there are buttons")
	}
	w.write(stranger, "/blok")
	if got := w.lastBlock(); got.Op != "" {
		t.Errorf("a stranger changed something: %+v", got)
	}
}

func TestBlockRefusals(t *testing.T) {
	for _, lang := range []string{"uz", "en"} {
		w := linked(t, lang)
		for _, refusal := range append([]blocker.Refusal{"something new"}, blocker.Refusals...) {
			w.server.blockErr = refusal
			w.write(owner, "/blocks")
			if text := w.telegram.last().text; strings.Contains(text, "block_") || strings.Contains(text, string(refusal)+"\"") {
				t.Errorf("%s: %q", refusal, text)
			}
		}
	}
}

func TestIPCommand(t *testing.T) {
	w := linked(t, "en")
	for _, bad := range []string{"/ip", "/ip x", "/ip 203.0.113.0/24", "/ip fe80::1%eth0", "/ip 203.0.113.5; reboot"} {
		w.write(owner, bad)
		w.contains(w.telegram.last(), "after the command")
	}
	if len(w.server.askedIPs) != 0 {
		t.Errorf("asked about %v", w.server.askedIPs)
	}
}

func TestBrokenBlockerIsTold(t *testing.T) {
	w := linked(t, "en")
	check := func() {
		w.now = w.now.Add(blockerCheck)
		w.locked(func() { w.checkBlocker(t.Context()) })
		w.work.Wait()
		w.locked(func() { w.deliver(t.Context()) })
	}
	told := func() (count int) {
		for _, m := range w.telegram.messages {
			if strings.Contains(m.text, "blocking of addresses does not work") {
				count++
			}
		}
		return count
	}
	w.server.blockErr = blocker.Failed
	check()
	if told() != 0 {
		t.Error("told after one failure")
	}
	check()
	check()
	if told() != 1 {
		t.Errorf("told %d times", told())
	}
}
