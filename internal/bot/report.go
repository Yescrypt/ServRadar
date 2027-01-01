package bot

import (
	"context"
	"errors"
	"html"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	pageSize    = 10 // findings in one list
	redsMost    = 50
	separateMax = 3 // findings that get an own message at once
	notesMost   = 8
	buttonMost  = 40 // characters of a name on a button
	sendAgain   = 10 * time.Minute
)

// startScan runs all checks and then reports. The caller has told the owner.
func (b *Bot) startScan(ctx context.Context) {
	if b.busy {
		return
	}
	b.state.lastScan, b.state.due = b.Now(), dueScan
	b.state.scanTries++ // a scan that ends the whole program must not do so for ever
	if err := b.saveState(ctx); err != nil {
		slog.Error("save the state", "error", err)
	}
	all := slices.DeleteFunc(b.active(), func(p part) bool { return p.name == partAttacks })
	b.runParts(ctx, all, func(failed bool) { b.scanned(ctx, failed) })
}

// scanned tells the result, and then the most urgent findings one by one.
func (b *Bot) scanned(ctx context.Context, failed bool) {
	most := separateMax
	if b.state.step == stepScan {
		most = 1 // the first impression must not be a flood
	}
	reds, err := b.pending(ctx, model.Red) // the report tells them, then they are not pending
	if err == nil {
		if failed {
			err = b.add(ctx, "failed", reply, waiting{About: aboutText, Text: b.t("bot.scan_failed", nil)})
		} else {
			err = b.add(ctx, aboutReport, reply, waiting{About: aboutReport})
		}
	}
	if err != nil {
		// Go on all the same: while the owner waits for a report, no news are told.
		slog.Error("save the report", "error", err)
	}
	b.state.due, b.state.scanTries = "", 0
	if b.state.step == stepScan {
		b.state.step = stepDone // ends the first start
	}
	if err := b.saveState(ctx); err != nil {
		slog.Error("save the state", "error", err)
	}
	b.flush(ctx)
	if !failed {
		for _, f := range reds[:min(most, len(reds))] {
			if err := b.addFinding(ctx, f.Fingerprint, urgent); err != nil {
				slog.Error("save a message", "error", err)
			}
		}
	}
	b.nextTry = time.Time{}
	b.deliver(ctx)
}

// deliver finds out what the owner does not know yet and sends what waits.
func (b *Bot) deliver(ctx context.Context) {
	if b.state.owner == 0 {
		return
	}
	// During the first start the report comes first. Later only the planned
	// messages wait for a scan that the owner has asked for.
	if b.state.step == stepDone {
		err := errors.Join(b.queueNews(ctx, separateMax), b.queuePorts(ctx))
		if b.state.due != dueScan {
			err = errors.Join(err, b.planMessages(ctx))
		}
		if err != nil && ctx.Err() == nil {
			slog.Error("not every message could be planned", "error", err)
		}
	}
	b.flush(ctx)
	if b.Now().Before(b.nextTry) {
		return
	}
	if err := b.cleanSolved(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("old messages could not be changed", "error", err)
		b.nextTry = b.Now().Add(sendAgain)
	}
}

// shownOf is how many of a sorted list are shown by name: a page, but no red
// one may hide behind "and more".
func shownOf(list []store.StoredFinding) int {
	reds := 0
	for reds < len(list) && list[reds].Severity == model.Red {
		reds++
	}
	return min(len(list), max(pageSize, min(reds, redsMost)))
}

// told remembers that the owner knows them.
func (b *Bot) told(ctx context.Context, list ...store.StoredFinding) error {
	for _, f := range list {
		if err := b.Store.MarkNotified(ctx, f.Fingerprint, f.Severity); err != nil && !errors.Is(err, store.ErrNoFinding) {
			return err
		}
	}
	return nil
}

// cleanSolved takes the details of solved findings out of the chat: an old
// chat must not become a map for somebody who gets hold of the phone.
func (b *Bot) cleanSolved(ctx context.Context) error {
	solved, messages, err := b.Store.SolvedMessages(ctx)
	if err != nil {
		return err
	}
	for _, f := range solved {
		if err := b.replace(ctx, messages[f.Fingerprint], b.t("bot.solved", nil)); err != nil {
			return err
		}
		if err := b.Store.SetMessage(ctx, f.Fingerprint, 0); err != nil {
			return err
		}
	}
	return nil
}

// replace writes a short text over an old message. When Telegram refuses, the
// owner has deleted the message, and that is as good.
func (b *Bot) replace(ctx context.Context, message int64, text string) error {
	err := b.Telegram.Edit(ctx, b.state.owner, message, text, nil)
	var refusal *telegram.Error
	if errors.As(err, &refusal) && refusal.Code == 400 {
		slog.Warn("an old message could not be changed", "error", err)
		return nil
	}
	return err
}

func (b *Bot) status(ctx context.Context) {
	if _, any := b.summary(); !any {
		key := "bot.not_scanned"
		if b.busy {
			key = "bot.busy"
		}
		_ = b.send(ctx, b.t(key, nil), nil)
		return
	}
	if err := b.add(ctx, aboutReport, reply, waiting{About: aboutReport}); err != nil {
		slog.Error("save a message", "error", err)
		return
	}
	b.flush(ctx)
}

// open returns the findings that the owner does not ignore, the urgent first.
func (b *Bot) open(ctx context.Context) ([]store.StoredFinding, error) {
	all, err := b.Store.Findings(ctx)
	return slices.DeleteFunc(all, func(f store.StoredFinding) bool { return f.Status == "ignored" }), err
}

// writeReport is the message about the whole server. It counts jobs, not
// vulnerabilities.
func (b *Bot) writeReport(ctx context.Context) (*letter, error) {
	last, _ := b.summary()
	list, err := b.open(ctx)
	if err != nil {
		return nil, err
	}
	count := map[model.Severity]int{}
	for _, f := range list {
		count[f.Severity]++
	}
	jobs := list[:count[model.Red]+count[model.Yellow]]
	score := assess.Score(count[model.Red], count[model.Yellow])
	params := map[string]string{"server": b.Config.ServerName, "projects": number(last.Projects), "jobs": number(len(jobs)),
		"score": number(score), "bar": bar(score), "grey": number(count[model.Grey]), "icon": icon(list)}

	title, verdict := "bot.report_title", "bot.report_jobs"
	if b.Config.Checks.NothingOn() {
		title = "bot.report_unrated"
	}
	unknown := b.unknown(last)
	if len(jobs) == 0 {
		verdict = "bot.report_no_jobs"
		if unknown != "" {
			params["icon"] = "⚠️" // not checked is not good
		}
	}
	parts := []string{b.t(title, params), b.t(verdict, params)}
	shown := jobs[:shownOf(jobs)]
	if len(shown) > 0 {
		parts = append(parts, b.jobs(shown, 0))
	}
	if len(jobs) > len(shown) {
		parts = append(parts, b.t("bot.more", map[string]string{"count": number(len(jobs) - len(shown))}))
	}
	if count[model.Grey] > 0 {
		parts = append(parts, b.t("bot.report_grey", params))
	}
	if unknown != "" {
		parts = append(parts, unknown)
	}
	if !last.At.IsZero() {
		parts = append(parts, b.t("bot.report_time", map[string]string{"time": b.clock(last.At)}))
	}
	return &letter{strings.Join(parts, "\n\n"), b.listButtons(ctx, shown, 0, len(list)), func(int64) error {
		// The others were only counted. That is enough, but not for urgent ones.
		return b.told(ctx, slices.Concat(shown, list[count[model.Red]:])...)
	}}, nil
}

func icon(list []store.StoredFinding) string {
	if len(list) == 0 || list[0].Severity == model.Grey {
		return "🟢"
	}
	return icons[list[0].Severity]
}

// zone is the time zone of the settings. Empty means the one of the server,
// while time.LoadLocation would take UTC.
func (b *Bot) zone() *time.Location {
	if b.Config.Timezone != "" {
		if zone, err := time.LoadLocation(b.Config.Timezone); err == nil {
			return zone
		}
	}
	return time.Local
}

func (b *Bot) clock(at time.Time) string { return at.In(b.zone()).Format("2006-01-02 15:04") }

// jobs is a numbered list, one line for each.
func (b *Bot) jobs(list []store.StoredFinding, offset int) string {
	lines := []string{}
	for i, f := range list {
		if i == shownOf(list) {
			lines = append(lines, b.t("bot.more", map[string]string{"count": number(len(list) - i)}))
			break
		}
		line := icons[f.Severity] + " " + number(offset+i+1) + ". " + b.title(f.Finding)
		if f.Status == "snoozed" {
			line += " ⏰"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// listButtons opens the shown findings, and the next page when there is one.
func (b *Bot) listButtons(ctx context.Context, shown []store.StoredFinding, offset, all int) [][]telegram.Button {
	rows := [][]telegram.Button{}
	row := []telegram.Button{}
	for i, f := range shown {
		label := number(offset+i+1) + ". " + b.short(f.Finding)
		row = append(row, slices.Concat(b.buttons(ctx, f.Fingerprint, []choice{{label, "open"}})...)...)
		if len(row) == 2 || i == len(shown)-1 {
			rows = append(rows, row)
			row = nil
		}
	}
	if next := offset + len(shown); next < all {
		rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.show_more", map[string]string{"count": number(all - next)}), "list " + number(next)}})...)
	}
	return rows
}

// short is the name of a finding on a button, which shows no tags. A number
// alone made people open the wrong one.
func (b *Bot) short(f model.Finding) string {
	params := b.params(f)
	text := params["subject"]
	switch f.Kind {
	case model.KindPackage, checks.KindEOL, checks.KindPort, checks.KindSecretFile:
		if f.ProjectName != "" {
			text = f.ProjectName + ": " + text
		}
	default: // the subject of the others is a code
		text = html.UnescapeString(b.title(f))
	}
	if name := []rune(text); len(name) > buttonMost {
		text = string(name[:buttonMost-1]) + "…"
	}
	return text
}

func (b *Bot) list(ctx context.Context, offset int) error {
	all, err := b.open(ctx)
	if err != nil {
		return err
	}
	if offset >= len(all) {
		return b.send(ctx, b.t("bot.old_button", nil), nil)
	}
	shown := all[offset:min(len(all), offset+pageSize)]
	return b.send(ctx, b.jobs(shown, offset), b.listButtons(ctx, shown, offset, len(all)))
}

// unknown lists what could not be checked. "We do not know" must not look like
// "everything is good".
func (b *Bot) unknown(last summary) string {
	lines := []string{}
	for _, note := range last.Notes {
		if line := b.note(note); !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	if last.Late {
		lines = append(lines, b.t("bot.late", nil))
	}
	if last.Warnings > 0 {
		lines = append(lines, b.t("bot.warnings", map[string]string{"count": number(last.Warnings)}))
	}
	if len(lines) == 0 {
		return ""
	}
	if hidden := len(lines) - notesMost; hidden > 0 {
		lines = append(lines[:notesMost], b.t("bot.more_in_terminal", map[string]string{"count": number(hidden)}))
	}
	return b.t("bot.unknown_title", nil) + "\n<blockquote expandable>" + strings.Join(lines, "\n") + "</blockquote>"
}

// hidden shows the findings that the owner does not want to see. message is
// the list to change, 0 for a new one.
func (b *Bot) hidden(ctx context.Context, message int64, offset int) {
	all, err := b.Store.Findings(ctx)
	if err != nil {
		slog.Error("read the findings", "error", err)
		_ = b.send(ctx, b.t("bot.error", nil), nil)
		return
	}
	ignored := slices.DeleteFunc(all, func(f store.StoredFinding) bool { return f.Status != "ignored" })
	text, rows := b.t("bot.hidden_none", nil), [][]telegram.Button(nil)
	if len(ignored) > 0 {
		if offset >= len(ignored) { // some are not hidden any more
			offset = 0
		}
		shown := ignored[offset:min(len(ignored), offset+pageSize)]
		text = b.t("bot.hidden", nil) + "\n\n" + b.jobs(shown, offset)
		for i, f := range shown {
			label := b.t("bot.unhide", map[string]string{"number": number(offset + i + 1)})
			rows = append(rows, b.buttons(ctx, f.Fingerprint, []choice{{label, "unhide"}})...)
		}
		if next := offset + len(shown); next < len(ignored) {
			rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.show_more", map[string]string{"count": number(len(ignored) - next)}), "hidden " + number(next)}})...)
		}
	}
	if message != 0 && b.Telegram.Edit(ctx, b.state.owner, message, text, rows) == nil {
		return
	}
	_ = b.send(ctx, text, rows)
}
