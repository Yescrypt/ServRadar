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
	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/store"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

func (w *world) contains(message sent, parts ...string) {
	w.t.Helper()
	for _, part := range parts {
		if !strings.Contains(message.text, part) {
			w.t.Errorf("no %q in %q", part, message.text)
		}
	}
}

func (w *world) count(want int) {
	w.t.Helper()
	if got := len(w.telegram.messages); got != want {
		w.t.Fatalf("%d messages, want %d: %+v", got, want, w.telegram.messages)
	}
}

// The whole way of a new owner, with a restart after every step.
func TestFirstStart(t *testing.T) {
	w := newWorld(t)
	w.server.findings = []model.Finding{pack("next", model.Red, "kev"), pack("axios", model.Red, "critical"), pack("qs", model.Yellow, "high")}
	restart := func() {
		t.Helper()
		w.state = state{}
		if err := w.loadState(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.locked(func() { w.resume(t.Context()) })
		w.work.Wait()
		w.locked(func() { w.deliver(t.Context()) })
	}
	w.write(owner, "/start")
	w.contains(w.telegram.last(), "Serverdagi kodni yuboring", "Send the code from your server")
	restart()
	w.count(1)
	w.write(owner, " k7qp–9xwm ") // as a phone writes it
	w.contains(w.telegram.last(), "Tilni tanlang / Choose a language")
	restart()
	w.tap(w.telegram.last(), "O'zbekcha")
	w.contains(w.telegram.last(), "Xush kelibsiz")
	if w.telegram.last().rows[0][0].URL != "https://t.me/x" {
		t.Error("no channel button")
	}
	restart()
	w.count(5)
	w.write(owner, "salom") // the step is shown again
	w.contains(w.telegram.last(), "Xush kelibsiz")
	w.tap(w.telegram.last(), "Obuna bo'ldim")
	w.count(9)
	w.contains(w.message(7), "Server tekshirilmoqda")
	w.contains(w.message(8), "🔴 <b>server-1</b>\n", "Ball: <b>", "3 ta loyiha", "<b>3 ta ish</b>", "🔴 1. ", "🔴 2. ", "🟡 3. ")
	w.contains(w.message(9), "<code>next</code> paketida xavfli zaiflik", "Begona odam", "hozir ishlatilyapti", "1.0.1")
	if w.telegram.menu[0].Command != "holat" {
		t.Error("menu", w.telegram.menu)
	}
	restart() // nothing is told twice
	w.count(9)
	if w.server.scans != 1 {
		t.Error(w.server.scans, "scans")
	}
}

func TestNoChannelsAndRestartInTheScan(t *testing.T) {
	w := newWorld(t)
	w.Config.Channels = nil
	w.server.err = errors.New("x")
	w.write(owner, code)
	w.tap(w.telegram.last(), "English")
	w.contains(w.telegram.last(), "The check failed", "/scan")
	w.telegram.fail = errors.New("no network")
	w.now = w.now.Add(scanEvery)
	w.write(owner, "/scan")
	before := len(w.telegram.messages)
	w.telegram.fail = nil
	w.now = w.now.Add(sendAgain)
	w.locked(func() { w.deliver(t.Context()) })
	w.count(before + 2)                               // also "the check has started"
	w.contains(w.telegram.last(), "The check failed") // it is told when that is possible
	w.server.err = nil

	// The program ends while the owner waits.
	w.state.due = dueScan
	if err := w.saveState(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.locked(func() { w.resume(t.Context()) })
	w.work.Wait()
	w.contains(w.telegram.last(), "Score: <b>100</b>", "Nothing urgent")
}

func TestStrangersGetNothing(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.write(owner, "/scan")
	w.count(3)
	before := w.telegram.last()
	for _, text := range []string{"/start", "/status", code, "hello"} {
		w.write(stranger, text)
	}
	w.pressAs(stranger, before, w.data(before, "Done"))
	group := func(u telegram.Update) { w.round(u) }
	group(telegram.Update{ID: 90, Message: &telegram.Message{From: telegram.User{ID: owner}, ChatID: -5, Text: "/status"}})
	group(telegram.Update{ID: 91, Callback: &telegram.Callback{From: telegram.User{ID: owner}, ChatID: -5, Data: w.data(before, "Done")}})
	group(telegram.Update{ID: 92})
	w.count(3)
	if len(w.telegram.answers) != 0 {
		t.Error("a stranger got an answer")
	}
	if len(w.strange) != 2 {
		t.Error("logged:", w.strange)
	}
	for id := range int64(2 * maxStranger) {
		w.logStranger(id + 5000)
	}
	if len(w.strange) > maxStranger {
		t.Error("the memory grows")
	}
	w.now = w.now.Add(time.Hour)
	w.logStranger(1)
	if len(w.strange) != 1 {
		t.Error("old IDs stay")
	}
}

func TestCode(t *testing.T) {
	w := newWorld(t)
	for _, text := range []string{"hello", "/status", "what is this bot for?", "<b>x</b>"} {
		w.write(stranger, text)
	}
	w.count(0)
	for range 2 * maxTries { // a typing mistake costs no try
		w.write(stranger, "AAAA-AAA")
		w.contains(w.telegram.last(), "This code is not right")
	}
	for range maxTries - 1 {
		w.write(stranger, "AAAA-AAAA")
		w.contains(w.telegram.last(), "Kod noto'g'ri", "This code is not right")
	}
	w.write(stranger, "AAAA-AAAA")
	w.write(owner, code)
	w.contains(w.telegram.last(), "--new-code")
	if w.state.owner != 0 {
		t.Fatal("a cancelled code works")
	}

	w.writeClaim("new")
	w.now = w.now.Add(10 * time.Minute)
	w.write(owner, code)
	if w.state.owner != 0 {
		t.Fatal("an expired code works")
	}

	w.writeClaim("newer")
	w.write(owner, code)
	if w.state.owner != owner {
		t.Fatal("the right code does not work")
	}
	// Without its database the bot has no owner, but the code is used up... in
	// the same database it can never work again.
	w.state = state{}
	w.write(stranger, code)
	if w.state.owner != 0 {
		t.Error("a used code works")
	}
}

func TestOwnerFromSettings(t *testing.T) {
	w := newWorld(t)
	w.Config.OwnerID = owner
	if err := w.loadState(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.write(stranger, code)
	w.count(0)
	w.write(owner, "/start")
	w.contains(w.telegram.last(), "Choose a language")
}

func TestFourResults(t *testing.T) {
	for _, test := range []struct {
		outcome scan.Outcome
		err     error
		want    []string
	}{
		{scan.Restart, nil, []string{"Restart it", "next"}},
		{scan.Still, nil, []string{"The installed version is 1.0.0"}},
		{scan.Unknown, nil, []string{"could not be checked", "list of projects"}},
		{scan.Unknown, errors.New("x"), []string{"could not be checked", "log"}},
		{scan.Solved, nil, []string{"✅ Solved"}},
	} {
		w := linked(t, "en")
		w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
		w.write(owner, "/scan")
		card := w.telegram.last()
		w.server.outcome, w.server.err = test.outcome, test.err
		w.server.notes = []assess.Note{{Code: "projects_unknown"}}
		w.tap(card, "Done")
		w.count(int(card.id))
		now := w.message(card.id)
		w.contains(now, test.want...)
		if test.outcome == scan.Solved {
			if len(now.rows) != 0 || strings.Contains(now.text, "next") || strings.Contains(now.text, "shop") {
				t.Error("details are left:", now)
			}
			continue
		}
		w.data(now, "Commands") // the buttons are there again
		// The second press of the same button does nothing.
		w.pressAs(owner, card, w.data(card, "Done"))
		if last := w.telegram.answers[len(w.telegram.answers)-1]; !strings.Contains(last, "outdated") {
			t.Error(last)
		}
	}
}

func TestSolvedByScan(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.write(owner, "/scan")
	card := w.telegram.last()
	w.now = w.now.Add(time.Hour)
	w.server.findings = nil
	w.telegram.fail = errors.New("no network")
	w.write(owner, "/scan")
	w.contains(w.message(card.id), "next")
	w.telegram.fail = nil
	w.now = w.now.Add(sendAgain)
	w.locked(func() { w.deliver(t.Context()) }) // the report and the change come later
	if now := w.message(card.id); now.text != "✅ Solved" || len(now.rows) != 0 {
		t.Error(now)
	}
	w.contains(w.telegram.last(), "Nothing urgent")
}

func TestCommandsSnoozeIgnore(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.write(owner, "/scan")
	id := w.telegram.last().id
	w.tap(w.message(id), "Commands")
	w.contains(w.message(id), "<pre>", "next@1.0.1", "/srv/shop-api")
	w.tap(w.message(id), "Back")
	w.contains(w.message(id), "What can happen")

	w.tap(w.message(id), "Remind")
	w.contains(w.message(id), "tomorrow")
	w.now = w.now.Add(23 * time.Hour)
	w.write(owner, "/status")
	w.contains(w.telegram.last(), "⏰")
	before := len(w.telegram.messages)
	w.now = w.now.Add(time.Hour)
	w.locked(func() { w.deliver(t.Context()) })
	w.count(before + 1)
	w.contains(w.message(id), "newer message") // only one message has the details
	id = w.telegram.last().id
	w.contains(w.message(id), "What can happen")

	w.tap(w.message(id), "Not a problem")
	w.contains(w.message(id), "Are you sure")
	w.tap(w.message(id), "No")
	w.tap(w.message(id), "Not a problem")
	w.tap(w.message(id), "Yes")
	w.contains(w.message(id), "/hidden")
	w.write(owner, "/holat") // the other name works, too
	w.contains(w.telegram.last(), "Nothing urgent", "100")
	w.write(owner, "/hidden")
	list := w.telegram.last()
	w.contains(list, "next")
	w.tap(list, "Bring back 1")
	w.contains(w.message(list.id), "no hidden")
	w.write(owner, "/status")
	w.contains(w.telegram.last(), "next")
}

func TestManyFindings(t *testing.T) {
	w := linked(t, "en")
	for i := range 25 {
		severity := []model.Severity{model.Red, model.Yellow, model.Grey}[min(i/6, 2)]
		w.server.findings = append(w.server.findings, pack(fmt.Sprintf("pkg%02d", i), severity, "high"))
	}
	w.write(owner, "/scan")
	w.count(5) // started, report, three cards
	report := w.message(2)
	w.contains(report, "<b>12</b>", "🔴 6. ", "🟡 10. ", "2 more", "Not urgent: 13")
	w.tap(report, "1. shop-api: pkg00")
	w.tap(report, "10. shop-api: pkg09")
	w.contains(w.telegram.last(), "pkg09")
	w.tap(report, "More (15)")
	w.contains(w.telegram.last(), "🟡 11. ", "⚪ 20. ")
	w.tap(w.telegram.last(), "More (5)")
	w.contains(w.telegram.last(), "⚪ 25. ")
	before := len(w.telegram.messages)
	w.write(owner, "/status")
	w.count(before + 1) // nothing is told as new again
}

func TestButtonNames(t *testing.T) {
	w := linked(t, "en")
	long := pack(strings.Repeat("ы", 100), model.Red)
	for want, f := range map[string]model.Finding{
		"shop-api: next": pack("next", model.Red),
		"/.env":          {Kind: "secret_file", Subject: "shop.example/.env"}, // Telegram must not learn the domain
		"redis 6379/tcp": {Kind: "port", Subject: "redis 6379/tcp", Port: 6379},
		"shop-api: " + strings.Repeat("ы", buttonMost-11) + "…": long,
	} {
		if got := w.short(f); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := w.short(model.Finding{Kind: "auto_update", Subject: "off"}); strings.ContainsAny(got, "<&_") || len(got) < 10 {
		t.Errorf("got %q", got)
	}
}

func TestScanLimitAndCommands(t *testing.T) {
	w := linked(t, "uz")
	w.plan.Parts = map[string]partState{}
	w.write(owner, "/status")
	w.contains(w.telegram.last(), "hali tekshirilmagan")
	w.write(owner, "/tekshir")
	w.write(owner, "/scan@x_bot now")
	w.contains(w.telegram.last(), "10 daqiqadan keyin")
	w.now = w.now.Add(scanEvery)
	w.write(owner, "/SCAN")
	if w.server.scans != 2 {
		t.Error(w.server.scans)
	}
	w.server.ports = []checks.OpenPort{{Proto: "tcp", Port: 5432, Process: "postgres", Scope: checks.ScopePublic},
		{Proto: "tcp", Port: 80, Container: "<web>", Scope: checks.ScopeLocal}, {Proto: "udp", Port: 53, Scope: checks.ScopeInternal}}
	w.write(owner, "/ports")
	w.contains(w.telegram.last(), "<b>5432</b>/tcp - postgres", "&lt;web&gt;", "to'liq bo'lmasligi")
	w.server.err = collectclient.ErrNotReachable
	w.write(owner, "/port")
	w.contains(w.telegram.last(), "collector.socket")
	w.write(owner, "/yordam")
	w.contains(w.telegram.last(), "TEKSHIRMAYDI")
	w.write(owner, "salom")
	w.contains(w.telegram.last(), "/yordam")
	w.write(owner, "/til")
	w.tap(w.telegram.last(), "English")
	w.contains(w.telegram.last(), "changed")
	if w.telegram.menu[0].Command != "status" {
		t.Error(w.telegram.menu)
	}
}

func TestOneCheckAtATime(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.write(owner, "/scan")
	card := w.telegram.last()
	w.busy = true
	w.tap(card, "Done")
	if last := w.telegram.answers[0]; !strings.Contains(last, "running") {
		t.Error(last)
	}
	w.now = w.now.Add(time.Hour)
	w.write(owner, "/scan")
	w.contains(w.telegram.last(), "running")
	w.busy = false
	w.server.outcome = scan.Solved
	w.tap(card, "Done") // the button was not used up
	w.contains(w.message(card.id), "Solved")
}

// Names come from folders that anybody on the server can make.
func TestHostileNames(t *testing.T) {
	names := []string{"<b>", "&amp;", "$(id)", "`id`", "a\nb", "x'; id; '", "{evil}", "</pre>"}
	for _, lang := range []string{"uz", "en"} {
		w := linked(t, lang)
		for i, name := range names {
			clean := model.CleanName(name)
			f := pack(clean, model.Red, "kev")
			f.Fingerprint, f.ProjectName, f.Container, f.Path, f.Summary = fmt.Sprint(i), clean, "", "/srv/"+clean, name
			f.CWEs = nil
			if clean != name {
				f.Path = "" // as the checks do it
			}
			for _, action := range []string{"commands", "back", "ignore", "snooze"} {
				w.server.findings = []model.Finding{f}
				if _, err := w.server.Scan(t.Context(), config.Checks{}, false); err != nil {
					t.Fatal(err)
				}
				if err := w.sendCard(t.Context(), f); err != nil {
					t.Fatal(err)
				}
				if err := w.actOn(t.Context(), action, f, w.telegram.last().id); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(w.telegram.last().text, "<pre>") {
					t.Errorf("a command with %q: %s", name, w.telegram.last().text)
				}
			}
		}
	}
}

// All kinds of findings and notes, in both languages. The fake refuses what is
// too long, not filled or missing.
func TestAllTexts(t *testing.T) {
	long := strings.Repeat("w", 80)
	for _, lang := range []string{"uz", "en"} {
		w := linked(t, lang)
		all := []model.Finding{}
		add := func(kind, subject string, reasons ...string) {
			f := model.Finding{Kind: kind, Subject: subject, Reasons: reasons, Severity: model.Yellow, Current: "12", Target: "24", Port: 5432,
				Names: []string{long, long, long, long, long, long, long, long, long}, Container: long}
			f.Fingerprint = fmt.Sprint(len(all))
			all = append(all, f)
		}
		add(checks.KindOS, checks.SubjectOldLists, checks.ReasonOSOldLists)
		add(checks.KindAutoUpdate, checks.SubjectAutoUpdateOff, "auto_update_off")
		add(checks.KindReboot, checks.SubjectReboot, checks.ReasonReboot)
		add(checks.KindRestart, checks.SubjectServices, "restart_needed", "restart_sessions")
		add(checks.KindEOL, "PHP", checks.ReasonEOLEnded, checks.ReasonEOLPaidSupport)
		add(checks.KindEOL, "Node.js", checks.ReasonEOLSoon)
		add(checks.KindPort, "postgresql 5432/tcp", "exposed_db", "published_by_docker")
		add(checks.KindSSH, checks.SubjectPasswords, "ssh_password", "ssh_match")
		add(checks.KindSSH, checks.SubjectEmptyPasswords, "ssh_empty_passwords")
		add(checks.KindSecretFile, "secret.example.com/.env", "secret_env")
		add(checks.KindCertificate, "secret.example.com", checks.ReasonCertSoon)
		add(checks.KindCertificate, "other.example.com", checks.ReasonCertEnded)
		add(checks.KindDisk, "/", checks.ReasonDiskFull)
		add(checks.KindDisk, "/"+long, checks.ReasonDiskFiles)
		for _, severity := range []model.Severity{model.Red, model.Yellow, model.Grey} {
			for _, reason := range []string{"malicious", "kev", "epss", "minor"} {
				f := pack(long, severity, reason, "indirect", "lock_only", "dev", "not_running", "exposure_unknown")
				f.Fingerprint, f.ProjectName, f.Container, f.CWEs = fmt.Sprint(len(all)), long, long, nil
				f.Summary = strings.Repeat("&", 5000)
				f.Fixes = append(f.Fixes, model.Fix{Current: "1", Notes: []string{"no_fix", "check_manually"}},
					model.Fix{Current: "2", Target: "3", WaitUntil: time.Now(), Notes: []string{"target_wait", "partly_fixed"}})
				all = append(all, f)
			}
		}
		w.server.findings = all
		w.server.notes = []assess.Note{{Code: "secret_no_answer", Params: map[string]string{"domain": "secret.example.com"}},
			{Code: "secret_partly_checked", Params: map[string]string{"domain": "secret.example.com"}}, {Code: "ssh_unknown"}}
		w.write(owner, "/scan")
		for _, f := range all {
			if err := w.sendCard(t.Context(), f); err != nil {
				t.Fatal(err)
			}
			if parts := telegram.Split(w.card(f, w.t0("bot.restart"))); len(parts) != 1 {
				t.Errorf("%s does not fit into one message", f.Kind)
			}
			if parts := telegram.Split(w.commandsText(f)); len(parts) != 1 {
				t.Errorf("the commands of %s do not fit into one message", f.Kind)
			}
		}
		for _, message := range w.telegram.messages {
			if strings.Contains(message.text, "example.com") {
				t.Error("a domain was sent:", message.text)
			}
		}
		for _, key := range []string{"conflict", "database_lost", "no_collector", "error", "scan_failed", "old_button", "busy"} {
			if err := w.send(t.Context(), w.t0("bot."+key), nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func (w *world) t0(key string) string { return w.Bot.t(key, nil) }

func TestErrorsOfTelegram(t *testing.T) {
	w := linked(t, "en")
	w.Config.Checks = config.Checks{} // no check runs beside this, the clock is not made for that
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pauses := []time.Duration{}
	w.Wait = func(_ context.Context, pause time.Duration) error {
		pauses = append(pauses, pause)
		w.now = w.now.Add(pause)
		return nil
	}
	script := []error{errors.New("x"), errors.New("x"), &telegram.Error{Code: 429, RetryAfter: time.Hour},
		telegram.ErrConflict, telegram.ErrConflict, telegram.ErrConflict, nil, telegram.ErrToken}
	calls, offsets := 0, []int64{}
	w.telegram.updates = func(offset int64) ([]telegram.Update, error) {
		offsets = append(offsets, offset)
		err := script[calls]
		calls++
		if errors.Is(err, telegram.ErrToken) {
			cancel() // systemd stops us
		}
		if err != nil {
			return nil, err
		}
		return []telegram.Update{{ID: 41, Message: &telegram.Message{From: telegram.User{ID: owner}, Private: true, Text: "/help"}}}, nil
	}
	if err := w.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != len(script) {
		t.Error("calls after the token was refused:", calls)
	}
	if fmt.Sprint(pauses) != "[10s 20s 1h0m0s 1m0s 1m0s 1m0s]" {
		t.Error(pauses)
	}
	w.count(3)
	w.contains(w.message(3), "was stopped")
	w.contains(w.message(1), "Another program uses the token")
	w.contains(w.message(2), "does NOT check")
	if offsets[len(offsets)-1] != 42 {
		t.Error(offsets)
	}
	if err := w.loadState(t.Context()); err != nil || w.state.offset != 42 {
		t.Error("the offset was not saved", w.state.offset, err)
	}
}

func TestEverythingOff(t *testing.T) {
	w := linked(t, "en")
	w.Config.Checks = config.Checks{NewVersion: true} // that says nothing about the server
	w.write(owner, "/status")
	w.contains(w.telegram.last(), "no score")
}

func TestOffset(t *testing.T) {
	w := linked(t, "en")
	for _, step := range []func() error{
		func() error { return w.know(t.Context(), 7) },
		func() error { return w.saveOffset(t.Context(), 42) },
		func() error { return w.loadState(t.Context()) },
		func() error { return w.know(t.Context(), 7) },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	if w.offset() != 42 {
		t.Error("the same bot:", w.offset())
	}
	w.now = w.now.Add(6 * 24 * time.Hour)
	if w.offset() != 0 {
		t.Error("after a quiet week:", w.offset())
	}
	w.now = w.now.Add(-6 * 24 * time.Hour)
	if err := w.know(t.Context(), 8); err != nil || w.offset() != 0 {
		t.Error("another bot:", w.offset(), err)
	}
}

// A second conflict within 10 minutes is told, one alone is not.
func TestOneConflict(t *testing.T) {
	w := linked(t, "en")
	for _, step := range []struct {
		after time.Duration
		want  int
	}{{0, 0}, {time.Hour, 0}, {time.Minute, 1}, {time.Minute, 1}, {25 * time.Hour, 1}, {time.Minute, 2}} {
		w.now = w.now.Add(step.after)
		w.tellConflict(t.Context())
		w.count(step.want)
	}
}

// Somebody else takes all updates, but sending works.
func TestUrgentNewsDuringConflict(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	if _, err := w.server.Scan(t.Context(), config.Checks{}, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	w.telegram.updates = func(int64) ([]telegram.Update, error) {
		if calls++; calls == 2 {
			cancel()
		}
		return nil, telegram.ErrConflict
	}
	if err := w.Run(ctx); err != nil {
		t.Fatal(err)
	}
	w.count(2)
	w.contains(w.message(1), "next")
	w.contains(w.message(2), "was stopped")
}

func TestDamagedDatabase(t *testing.T) {
	w := linked(t, "uz")
	fresh := newWorld(t)
	fresh.Owner = w.Owner
	load := func() {
		t.Helper()
		if err := fresh.loadState(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	load()
	if fresh.state.owner != 0 {
		t.Error("the copy is only for a damaged database")
	}
	fresh.Store.CorruptCopy = "/x"
	fresh.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	load()
	fresh.locked(func() { fresh.resume(t.Context()) })
	fresh.work.Wait()
	fresh.count(3)
	fresh.contains(fresh.message(1), "bazasi buzilgan")
	fresh.contains(fresh.message(3), "next")
}

func TestAnotherOwnerInSettings(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.write(owner, "/scan")
	w.Config.OwnerID, w.Config.Channels = stranger, nil
	if err := w.loadState(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := len(w.telegram.messages)
	w.write(owner, "/status")
	w.count(before)
	w.write(stranger, "/start")
	w.pressAs(stranger, w.telegram.last(), w.data(w.telegram.last(), "English"))
	last := w.telegram.last()
	w.contains(last, "next") // the new owner hears everything that is open
	if last.chat != stranger {
		t.Error(last)
	}
}

func TestSolvedButMaybeNotRestarted(t *testing.T) {
	w := linked(t, "en")
	f := pack("next", model.Red, "kev")
	w.server.findings = []model.Finding{f}
	w.write(owner, "/scan")
	card := w.telegram.last()
	if err := w.Store.SyncFindings(t.Context(), w.now, nil, func(model.Finding) bool { return true }); err != nil {
		t.Fatal(err)
	}
	w.locked(func() {
		w.rechecked(t.Context(), card.id, f, &scan.Checked{Outcome: scan.Solved, MayRunOld: true}, nil)
	})
	w.locked(func() { w.deliver(t.Context()) })
	w.contains(w.message(card.id), "restart it now")
	if strings.Contains(w.message(card.id).text, "next") {
		t.Error("details are left")
	}
}

// Invented projects must not push a real red finding out of sight.
func TestEveryRedIsNamed(t *testing.T) {
	w := linked(t, "en")
	const all = redsMost + 20
	for i := range all {
		w.server.findings = append(w.server.findings, pack(fmt.Sprintf("pkg%03d", i), model.Red, "high"))
	}
	w.write(owner, "/scan")
	for range 10 {
		w.locked(func() { w.deliver(t.Context()) })
	}
	if n := len(w.telegram.messages); n > 10 {
		t.Error("a flood of", n, "messages")
	}
	w.now = w.now.Add(floodPause)
	for range 10 {
		w.locked(func() { w.deliver(t.Context()) })
	}
	text := ""
	for _, message := range w.telegram.messages {
		text += message.text
	}
	for i := range all {
		if !strings.Contains(text, fmt.Sprintf("pkg%03d", i)) {
			t.Errorf("pkg%03d was never named", i)
		}
	}
	before := len(w.telegram.messages)
	w.locked(func() { w.deliver(t.Context()) })
	w.count(before)

	f := pack("many", model.Red, "kev")
	for i := range 5000 {
		f.Fixes = append(f.Fixes, model.Fix{Current: fmt.Sprint(i), Target: "9"})
	}
	if parts := telegram.Split(w.card(f, "")); len(parts) != 1 {
		t.Error("one finding fills", len(parts), "messages")
	}
}

func TestManyHidden(t *testing.T) {
	w := linked(t, "en")
	for i := range pageSize + 3 {
		w.server.findings = append(w.server.findings, pack(fmt.Sprintf("pkg%02d", i), model.Yellow, "high"))
	}
	w.write(owner, "/scan")
	w.work.Wait()
	for _, f := range w.server.findings {
		if err := w.Store.IgnoreFinding(t.Context(), f.Fingerprint); err != nil {
			t.Fatal(err)
		}
	}
	w.write(owner, "/hidden")
	first := w.telegram.last()
	w.tap(first, "More (3)")
	last := w.telegram.last()
	w.contains(last, number(pageSize+3)+".")
	w.tap(last, "Bring back "+number(pageSize+3))
	all, err := w.Store.Findings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if ignored := slices.DeleteFunc(all, func(f store.StoredFinding) bool { return f.Status != "ignored" }); len(ignored) != pageSize+2 {
		t.Errorf("%d are still hidden", len(ignored))
	}
}

// A command in the texts can be copied with a tap, and a name cannot break the tags.
func TestCommandsInCards(t *testing.T) {
	w := newWorld(t)
	for _, test := range []struct {
		finding model.Finding
		want    string
	}{
		{model.Finding{Kind: "auto_update", Severity: model.Yellow, Subject: "off", Reasons: []string{"auto_update_off"}}, "<code>sudo dpkg-reconfigure -plow unattended-upgrades</code>"},
		{model.Finding{Kind: "restart", Severity: model.Yellow, Subject: "services", Names: []string{"sudo evil.com<b>"}, Reasons: []string{"restart_needed"}}, "&lt;b&gt;"},
	} {
		card := w.card(test.finding, "")
		w.telegram.check(card, nil)
		if !strings.Contains(card, test.want) {
			t.Errorf("no %q in %q", test.want, card)
		}
	}
}
