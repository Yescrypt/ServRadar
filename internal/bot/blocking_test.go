package bot

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/model"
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
	for _, row := range w.telegram.last().rows {
		if row[0].URL == "" {
			t.Errorf("there is a button to block: %+v", row)
		}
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
			if strings.Contains(m.text, "Blocking does not work") {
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

func TestCloseAndOpenAPort(t *testing.T) {
	w := linked(t, "en")
	redis := model.ClosedPort{Port: 6379, Proto: "tcp"}
	w.server.ports = []checks.OpenPort{{Proto: "tcp", Port: 22, Process: "sshd", Scope: checks.ScopePublic, SSH: true},
		{Proto: "tcp", Port: 3000, Process: "next-server (v1", Scope: checks.ScopePublic},
		{Proto: "tcp", Port: 6379, Process: "redis-server", Scope: checks.ScopePublic}, {Proto: "tcp", Port: 53, Scope: checks.ScopeLocal}}
	labels := func() (all []string) {
		for _, row := range w.telegram.last().rows {
			for _, button := range row {
				all = append(all, button.Text)
			}
		}
		return all
	}
	w.write(owner, "/ports")
	w.contains(w.telegram.last(), "- next-server\n", "send its number")
	if got := labels(); !slices.Equal(got, []string{"🔒 3000/tcp", "🔒 6379/tcp"}) {
		t.Errorf("buttons: %v", got)
	}
	w.tap(w.telegram.last(), "6379")
	w.contains(w.telegram.last(), "Close this port?", "<b>6379</b>/tcp - redis-server")
	w.write(owner, "6379") // the same by its number
	question := w.telegram.last()
	w.contains(question, "Close this port?")
	if got := w.lastBlock(); got.Op != "" {
		t.Fatalf("closed without a question: %+v", got)
	}
	w.tap(question, "Close 6379/tcp")
	if got := w.lastBlock(); got != (blocker.Request{Op: "close", ClosedPort: redis}) {
		t.Errorf("asked %+v", got)
	}

	w.server.lists.Ports = []model.ClosedPort{redis}
	w.write(owner, "/ports")
	w.contains(w.telegram.last(), "Closed by you:</b>\n<b>6379</b>/tcp - redis-server")
	if got := labels(); !slices.Equal(got, []string{"🔓 6379/tcp", "🔒 3000/tcp"}) {
		t.Errorf("buttons: %v", got)
	}
	w.write(owner, "/port 6379/tcp")
	w.tap(w.telegram.last(), "Open 6379/tcp")
	if got := w.lastBlock(); got != (blocker.Request{Op: "open", ClosedPort: redis}) {
		t.Errorf("asked %+v", got)
	}

	for text, want := range map[string]string{"22": "lock yourself out", "53": "not open to the outside", "0": "between 1 and", "/port x": "between 1 and"} {
		w.write(owner, text)
		w.contains(w.telegram.last(), want)
		if len(labels()) != 0 {
			t.Errorf("%s: buttons %v", text, labels())
		}
	}
	// SSH has moved to the port since the question.
	w.server.lists.Ports = nil
	w.server.ports[2].SSH = true
	before := len(w.server.blockAsked)
	w.tap(question, "Close 6379/tcp")
	w.contains(w.telegram.last(), "lock yourself out")
	if got := w.server.blockAsked[before:]; slices.ContainsFunc(got, func(r blocker.Request) bool { return r.Op == blocker.OpClose }) {
		t.Errorf("SSH was closed: %+v", got)
	}

	w.server.blockErr = blocker.ErrOff
	w.write(owner, "/ports")
	w.contains(w.telegram.last(), "--blocking on")
	if len(labels()) != 0 {
		t.Errorf("buttons although blocking is off: %v", labels())
	}
}
