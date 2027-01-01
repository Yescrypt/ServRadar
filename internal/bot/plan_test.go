package bot

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

// pass lets the time go by, as the loop of Run does it.
func (w *world) pass(d, step time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(step)
		w.locked(func() { w.turn(w.t.Context()) })
		w.work.Wait()
	}
}

// after returns the texts since the message with that number.
func (w *world) after(count int) (texts []string) {
	for _, m := range w.telegram.messages[count:] {
		texts = append(texts, m.text)
	}
	return texts
}

func having(texts []string, part string) (n int) {
	for _, text := range texts {
		if strings.Contains(text, part) {
			n++
		}
	}
	return n
}

// restarted is a new process with the same database.
func (w *world) restarted() {
	w.t.Helper()
	if err := errors.Join(w.loadState(w.t.Context()), w.loadPlan(w.t.Context())); err != nil {
		w.t.Fatal(err)
	}
	w.busy, w.started, w.diedAt = false, w.now, w.state.alive
}

func TestPartsRunInTime(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.pass(24*time.Hour, time.Minute)
	runs := map[config.Checks]int{}
	for _, one := range w.server.parts {
		runs[one]++
	}
	packages, daily, ports := runs[parts[0].checks], runs[parts[1].checks], runs[parts[2].checks]
	// 5 to 6 minutes for the ports. 12 hours and up to 10% for the packages, 6 hours for the attacks between them.
	if packages < 2 || packages > 4 || daily > 1 || ports < 220 || ports > 289 {
		t.Error("packages", packages, "daily", daily, "ports", ports)
	}
	w.Config.Checks = config.Checks{Ports: true}
	w.server.parts = nil
	w.pass(48*time.Hour, 30*time.Minute)
	if slices.ContainsFunc(w.server.parts, func(c config.Checks) bool { return !c.Ports }) {
		t.Error("something that is switched off ran")
	}
}

func TestBrokenPart(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.plan.Parts["ports"] = partState{}
	saved := time.Time{}
	w.server.scan = func(config.Checks) {
		other := &Bot{Store: w.Store}
		if err := other.loadPlan(t.Context()); err != nil {
			t.Error(err)
		}
		saved = other.plan.Parts["ports"].Next
		panic("a strange file")
	}
	w.pass(time.Minute, time.Minute)
	if !saved.After(w.now) {
		t.Error("a part that ends the program would do so again at once")
	}
	w.server.scan = nil
	w.pass(10*time.Minute, time.Minute)
	if len(w.server.parts) < 2 {
		t.Error("the schedule has stopped")
	}
	w.server.collectorErr = errors.New("x")
	w.plan.Parts[partPackages] = partState{}
	w.pass(time.Minute, time.Minute)
	if next := w.plan.Parts[partPackages].Next.Sub(w.now); next > retryPart {
		t.Error("the next try without the collector is in", next)
	}
}

// Friday 2027-01-01 09:00 is the start of every world.
func TestWeekAfterThreeWeeksOff(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.pass(4*24*time.Hour, time.Hour)
	if got := w.after(0); having(got, "No new problems") != 1 || len(got) != 1 {
		t.Fatal(got)
	}
	w.now = w.now.Add(3 * 7 * 24 * time.Hour)
	w.restarted()
	w.locked(func() { w.greet(t.Context()); w.deliver(t.Context()) })
	if got := w.after(1); having(got, "did not run for 21 days") != 1 || len(got) != 1 {
		t.Error("before the checks:", got)
	}
	w.pass(6*time.Hour, 5*time.Minute)
	got := w.after(2)
	if len(got) != 1 || !strings.Contains(got[0], "✅") || !strings.Contains(got[0], "No new problems") {
		t.Error("after the checks:", got)
	}
}

func TestQuietWeek(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("grey", model.Grey, "minor")}
	// Every day a new one that is not urgent.
	for day := range 21 {
		w.server.findings = append(w.server.findings, pack(fmt.Sprintf("pkg%02d", day), model.Yellow, "high"))
		before := len(w.telegram.messages)
		w.pass(24*time.Hour, 2*time.Hour)
		if n := len(w.telegram.messages) - before; n > 1 {
			t.Error("day", day, "had", n, "messages", w.after(before))
		}
	}
	got := w.after(0)
	if len(got) > 15 || having(got, "Jobs for this week") != 3 || having(got, "grey") != 0 {
		t.Error(len(got), got)
	}
	all := strings.Join(got, "\n")
	for _, name := range []string{"pkg00", "pkg01", "pkg14"} {
		if !strings.Contains(all, name) {
			t.Error("nobody told", name)
		}
	}
}

func TestUrgentEveryDay(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.pass(time.Hour, time.Hour)
	w.server.findings = []model.Finding{pack("next", model.Red, "kev"), pack("qs", model.Yellow, "high")}
	w.pass(10*time.Minute, time.Minute)
	if got := w.after(0); len(got) != 1 || having(got, "What can happen") != 1 {
		t.Fatal("at once:", got)
	}
	w.pass(23*time.Hour, 10*time.Minute) // Saturday 09:10
	got := w.after(1)
	if len(got) != 1 || !strings.Contains(got[0], "still open: <b>1</b>") || !strings.Contains(got[0], "qs") || !strings.Contains(got[0], "🟡 2. ") {
		t.Fatal("the next morning:", got)
	}
	w.pass(2*24*time.Hour, 30*time.Minute) // Monday: only the weekly one
	got = w.after(2)
	if len(got) != 2 || having(got, "still open") != 1 || having(got, "Jobs for this week: <b>2</b>") != 1 || having(got[:1], "qs") != 0 {
		t.Fatal(got)
	}
	w.server.findings = nil
	w.pass(24*time.Hour, 30*time.Minute)
	if got := w.after(4); len(got) != 0 {
		t.Error("solved, but told:", got)
	}
	w.pass(6*24*time.Hour, time.Hour)
	if got := w.after(4); len(got) != 1 || !strings.Contains(got[0], "score: <b>100</b>") || !strings.Contains(got[0], "solved last week: 2") {
		t.Error("the next week:", got)
	}
}

func TestWeeklyIsHonest(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	write := func(want ...string) string {
		t.Helper()
		l, err := w.writeWeekly(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		w.telegram.check(l.text, l.rows)
		w.contains(sent{text: l.text}, want...)
		return l.text
	}
	write("✅", "No new problems", "2027-01-01 09:00")
	state := w.plan.Parts[partPackages]
	state.Notes = []assess.Note{{Code: "kev_old", Params: map[string]string{"days": "3"}}}
	w.plan.Parts[partPackages] = state
	if text := write("not everything could be checked", "3 days old"); strings.Contains(text, "✅") {
		t.Error(text)
	}
	state.Notes = nil
	w.plan.Parts[partPackages] = state
	w.now = w.now.Add(30 * time.Hour)
	if text := write("did not run in time"); strings.Contains(text, "✅") {
		t.Error(text)
	}
	w.now = w.now.Add(-30 * time.Hour)
	w.Config.Checks.SSH = false
	if text := write("SSH"); strings.Contains(text, "✅") {
		t.Error(text)
	}
	w.Config.Checks = config.Checks{NewVersion: true}
	if text := write("no score"); strings.Contains(text, "✅") {
		t.Error(text)
	}
	w.plan.NewVersion = "0.2.0"
	write("ServerQalqon 0.2.0")
}

func TestWeeklyAndMonthlyTexts(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"uz", "en"} {
		w := linked(t, lang)
		score := 75
		w.plan.Score = &score
		f := pack("django", model.Red, "kev")
		f.VulnIDs = []string{"a", "b", "c", "d"}
		soon := model.Finding{Fingerprint: "eol", Kind: checks.KindEOL, Severity: model.Yellow, Subject: "Node.js", Current: "22",
			Reasons: []string{checks.ReasonEOLSoon}, EndsAt: w.now.AddDate(0, 0, 90)}
		own := model.Finding{Fingerprint: "own", Kind: checks.KindServerQalqon, Severity: model.Red, Subject: checks.SubjectServerQalqon,
			Current: "0.1.0", Target: "0.2.0", Reasons: []string{checks.ReasonSecurityRelease}}
		w.server.findings = []model.Finding{f, soon, own, pack("qs", model.Yellow, "high"), pack("ms", model.Grey, "minor"), pack("hide", model.Yellow, "high")}
		if _, err := w.server.Scan(t.Context(), config.Checks{}, false); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(w.Store.IgnoreFinding(t.Context(), "fp-hide"), w.sendCard(t.Context(), own)); err != nil {
			t.Fatal(err)
		}
		w.contains(w.telegram.last(), "0.2.0")
		for _, about := range []string{aboutWeekly, aboutMonthly} {
			if err := w.add(t.Context(), about, news, waiting{About: about}); err != nil {
				t.Fatal(err)
			}
		}
		w.flush(t.Context())
		w.count(3)
		w.contains(w.message(2), "75", "<code>django</code>", "1.0.1", "4", "🔴 2. ", "🟡 3. ", "1")
		w.contains(w.message(3), "<code>ms</code>", "2027-04-01", map[string]string{"uz": "/yashirin", "en": "/hidden"}[lang])
		if *w.plan.Score == 75 {
			t.Error("the score was not remembered")
		}
	}
}

// Telegram is away for two hours. What was solved is not told any more.
func TestTelegramAway(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.pass(time.Hour, 10*time.Minute)
	w.telegram.fail = errors.New("no network")
	w.locked(func() { w.offline(t.Context()) })
	w.server.findings = []model.Finding{pack("next", model.Red, "kev"), pack("axios", model.Red, "critical")}
	w.pass(time.Hour, time.Minute)
	w.server.findings = w.server.findings[:1]
	w.pass(time.Hour, time.Minute)
	w.count(0)
	w.restarted() // also over a restart
	w.telegram.fail = nil
	w.locked(func() { w.online(t.Context()) })
	w.count(2)
	w.contains(w.message(1), "next", "What can happen")
	w.contains(w.message(2), "for the last 2 hours")
	w.locked(func() { w.online(t.Context()) })
	w.count(2)
}

// The process ends while a message is on its way.
func TestKilledWhileSending(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	if _, err := w.server.Scan(t.Context(), config.Checks{}, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancelling := &cancelTelegram{fakeTelegram: w.telegram, cancel: cancel}
	w.Telegram = cancelling
	w.deliver(ctx)
	w.count(0)
	w.Telegram = w.telegram
	w.restarted()
	w.locked(func() { w.deliver(t.Context()) })
	w.count(1)
	w.contains(w.message(1), "next")
}

type cancelTelegram struct {
	*fakeTelegram
	cancel func()
}

func (c *cancelTelegram) Send(context.Context, int64, string, [][]telegram.Button) (int64, error) {
	c.cancel()
	return 0, context.Canceled
}

func TestRefusedMessages(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.telegram.fail = &telegram.Error{Code: 400, Description: "bad"}
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.plan.Parts["ports"] = partState{}
	w.write(owner, "/help")
	w.pass(5*time.Hour, 10*time.Minute)
	if n, err := w.Store.WaitingMessages(t.Context()); n != 1 || err != nil {
		t.Error("only the urgent one is kept:", n, err)
	}
	w.telegram.fail = nil
	w.pass(time.Hour, 10*time.Minute)
	w.count(1)
	w.contains(w.message(1), "next")
}

// An urgent message goes before the answers, and an old answer helps nobody.
func TestOrderOfTheQueue(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.telegram.fail = errors.New("no network")
	w.write(owner, "/help")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.plan.Parts["ports"] = partState{}
	w.pass(time.Minute, time.Minute)
	if err := w.notify(t.Context(), "x", "something else"); err != nil {
		t.Fatal(err)
	}
	w.telegram.fail = nil
	w.locked(func() { w.online(t.Context()) })
	w.count(3)
	w.contains(w.message(1), "next")
	w.contains(w.message(2), "does NOT check")

	w.telegram.fail = errors.New("no network")
	w.write(owner, "/help")
	w.now = w.now.Add(25 * time.Hour)
	w.telegram.fail = nil
	w.locked(func() { w.online(t.Context()) })
	if got := w.after(3); having(got, "does NOT check") != 0 {
		t.Error(got)
	}
}

func TestStopAndStart(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	run := func() {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		w.telegram.updates = func(int64) ([]telegram.Update, error) { cancel(); return nil, nil }
		if err := w.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run()
	w.count(1)
	w.contains(w.message(1), "was stopped")
	w.now = w.now.Add(45 * time.Minute)
	run()
	w.count(2)
	w.contains(w.message(1), "runs again", "45 min")
	w.contains(w.message(2), "was stopped")

	// Now it dies without a goodbye, ten times.
	for i := range 10 {
		w.restarted()
		w.locked(func() { w.online(t.Context()); w.greet(t.Context()); w.turn(t.Context()) })
		w.work.Wait()
		w.now = w.now.Add(time.Minute)
		if i == 0 {
			w.contains(w.message(2), "runs again")
		}
	}
	w.count(3)
	w.contains(w.message(3), "has started again", "1 min")
	w.now = w.now.Add(3 * time.Hour)
	w.restarted()
	w.locked(func() { w.greet(t.Context()); w.flush(t.Context()) })
	w.contains(w.telegram.last(), "did not run for 3 hours")
}

// The clock was years ahead and is right again.
func TestWrongClock(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	right := w.now
	w.now = right.AddDate(10, 0, 0)
	w.telegram.fail = errors.New("no network")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.pass(8*24*time.Hour, 2*time.Hour)
	w.now = right
	w.telegram.fail = nil
	w.server.parts = nil
	w.pass(4*24*time.Hour, time.Hour)
	if len(w.server.parts) < 50 || having(w.after(0), "Jobs for this week") == 0 || having(w.after(0), "What can happen") != 1 {
		t.Error(len(w.server.parts), w.after(0))
	}
}

// The owner has pressed "Done": the packages that were read before must not
// bring the finding back.
func TestRecheckForgetsKnown(t *testing.T) {
	t.Parallel()
	l := &Local{known: &scan.Known{}, Socket: "/nowhere", Saved: linked(t, "en").Store}
	_, _ = l.Recheck(t.Context(), model.Finding{Kind: checks.KindPort})
	if l.known != nil {
		t.Error("the old list is still there")
	}
}

// A scan that the owner waits for ends the whole program each time.
func TestScanKillsTheProgram(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	w.state.step, w.state.due = stepScan, dueScan
	for range scanTriesMost {
		w.busy = false
		w.state.scanTries++
		if err := w.saveState(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.restarted()
	}
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.locked(func() { w.resume(t.Context()) })
	w.work.Wait()
	if w.server.scans != 0 || w.state.step != stepDone {
		t.Error("it is tried again:", w.server.scans, w.state.step)
	}
	w.plan.Parts["ports"] = partState{}
	w.pass(2*time.Minute, time.Minute)
	got := w.after(0)
	if having(got, "The check failed") != 1 || having(got, "What can happen") != 1 {
		t.Error(got)
	}
}

// The packages can take two hours. The ports do not wait for them.
func TestPortsBesidePackages(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	hold := make(chan bool)
	ports := make(chan bool, 9)
	w.server.scan = func(c config.Checks) {
		if c.Packages {
			<-hold
		} else {
			ports <- true
		}
	}
	w.plan.Parts[partPackages], w.plan.Parts[partPorts] = partState{}, partState{}
	w.locked(func() { w.turn(t.Context()) })
	select {
	case <-ports:
	case <-time.After(5 * time.Second):
		t.Error("the ports wait")
	}
	close(hold)
	w.work.Wait()
}

// A new port is told at once, and a user who opens many cannot fill the chat or
// hide the one of a service.
func TestNewPortAtOnce(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	port := func(number int, owner string) model.Finding {
		name := fmt.Sprintf("port %d/tcp", number)
		return model.Finding{Fingerprint: name, Kind: "port", Severity: model.Yellow, Subject: name, Port: number, Owner: owner,
			Current: "<nc>", Reasons: []string{checks.ReasonNewPort, checks.ReasonOpenedBy}}
	}
	w.server.findings = []model.Finding{pack("slow", model.Yellow)}
	for i := range 9 {
		w.server.findings = append(w.server.findings, port(5000+i, "1000"))
	}
	w.server.findings = append(w.server.findings, port(4444, ""))
	before := len(w.telegram.messages)
	w.pass(10*time.Minute, time.Minute)
	got := w.after(before)
	if having(got, "Open port: port 50") != newPortsMost || having(got, "4444/tcp") != 1 || having(got, "opened it: &lt;nc&gt;") != newPortsMost+1 || having(got, "slow") != 0 {
		t.Errorf("%d messages: %q", len(got), got)
	}
	w.restarted()
	w.pass(10*time.Minute, time.Minute)
	if again := w.after(before + len(got)); having(again, "Open port") != 0 {
		t.Errorf("told again: %q", again)
	}
}

// The disk is full: the owner is told directly, once in a day.
func TestNothingCanBeSaved(t *testing.T) {
	t.Parallel()
	w := linked(t, "en")
	if err := w.Store.Close(); err != nil {
		t.Fatal(err)
	}
	w.pass(3*time.Hour, 10*time.Minute)
	w.count(1)
	w.contains(w.message(1), "cannot save", "df -h")
	w.pass(22*time.Hour, time.Hour)
	w.count(2)

	// The report of a scan cannot be saved, and the schedule goes on all the same.
	w.state.due = dueScan
	w.locked(func() { w.scanned(t.Context(), false) })
	if w.state.due != "" {
		t.Error("everything waits for a report that never comes")
	}
}
