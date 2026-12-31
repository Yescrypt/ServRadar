package bot

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/servradar/internal/assess"
	"github.com/Yescrypt/servradar/internal/model"
	"github.com/Yescrypt/servradar/internal/scan"
	"github.com/Yescrypt/servradar/internal/store"
	"github.com/Yescrypt/servradar/internal/telegram"
)

const (
	pageSize    = 10 // findings in one list
	redsMost    = 50
	separateMax = 3 // findings that get an own message at once
	notesMost   = 8
	sendAgain   = 10 * time.Minute
)

// summary is what a report needs beside the stored findings.
type summary struct {
	At       time.Time
	Projects int
	Notes    []assess.Note
	Warnings int
	Rated    bool // false: everything is switched off
}

// startScan runs a whole scan and then reports. The caller has told the owner.
func (b *Bot) startScan(ctx context.Context) {
	if b.busy {
		return
	}
	b.state.lastScan, b.state.due = b.Now(), dueScan
	if err := b.saveState(ctx); err != nil {
		slog.Error("save the state", "error", err)
	}
	b.start(ctx, scanTime, func(limited context.Context) func() {
		result, err := b.Server.Scan(limited)
		return func() { b.scanned(ctx, result, err) }
	})
}

func (b *Bot) scanned(ctx context.Context, result *scan.Result, err error) {
	if err == nil {
		err = b.saveSummary(ctx, result)
	}
	if err != nil {
		slog.Error("the scan failed", "error", err)
		b.state.due = dueFailed
	} else {
		b.state.due = dueReport
	}
	if err := b.saveState(ctx); err != nil {
		slog.Error("save the state", "error", err)
	}
	b.nextTry = time.Time{}
	b.deliver(ctx)
}

func (b *Bot) saveSummary(ctx context.Context, r *scan.Result) error {
	raw, err := json.Marshal(summary{At: r.At, Projects: r.Projects, Notes: r.Notes, Warnings: len(r.Warnings), Rated: r.Score != nil})
	if err != nil {
		return err
	}
	return b.Store.SaveSettings(ctx, map[string]string{"summary": string(raw)})
}

// finishFirst ends the first start.
func (b *Bot) finishFirst(ctx context.Context) {
	if b.state.step == stepScan {
		b.state.step = stepDone
	}
	if err := b.saveState(ctx); err != nil {
		slog.Error("save the state", "error", err)
	}
}

// deliver sends everything that the owner does not know yet. It runs after
// every answer of Telegram, so what failed is tried again.
func (b *Bot) deliver(ctx context.Context) {
	if b.state.owner == 0 || b.Now().Before(b.nextTry) || b.state.step != stepDone && b.state.due != dueReport && b.state.due != dueFailed {
		return
	}
	if err := errors.Join(b.cleanSolved(ctx), b.deliverNews(ctx)); err != nil && ctx.Err() == nil {
		slog.Warn("not everything could be delivered", "error", err)
		b.nextTry = b.Now().Add(sendAgain)
	}
}

func (b *Bot) deliverNews(ctx context.Context) error {
	switch b.state.due {
	case dueFailed:
		if err := b.send(ctx, b.t("bot.scan_failed", nil), nil); err != nil {
			return err
		}
		b.state.due = "" // the owner can ask again
		b.finishFirst(ctx)
	case dueReport:
		text, shown, rows, err := b.report(ctx)
		if err != nil {
			return err
		}
		if err := b.send(ctx, text, rows); err != nil {
			return err
		}
		most := separateMax
		if b.state.step == stepScan {
			most = 1 // the first impression must not be a flood
		}
		b.state.due = ""
		b.finishFirst(ctx)
		return b.tellPending(ctx, most, shown)
	}
	if b.busy {
		return nil // the scan tells what it finds itself
	}
	if err := b.Store.WakeSnoozed(ctx, b.Now()); err != nil {
		return err
	}
	return b.tellPending(ctx, separateMax, nil)
}

// tellPending sends the most urgent findings as own messages. The others are in
// the report, which has shown some by name, or in a list of their own.
func (b *Bot) tellPending(ctx context.Context, most int, shown []store.StoredFinding) error {
	reported := shown != nil
	pending, err := b.Store.PendingFindings(ctx)
	if err != nil || len(pending) == 0 {
		return err
	}
	separate := 0
	for separate < len(pending) && separate < most && (pending[separate].Severity == model.Red || !reported && len(pending) <= most) {
		separate++
	}
	rest := pending[separate:]
	if !reported && len(rest) > 0 {
		text := b.t("bot.news", map[string]string{"server": b.Config.ServerName, "count": number(len(rest))}) + "\n\n" + b.jobs(rest, 0)
		shown = rest[:shownOf(rest)]
		rows := b.buttons(ctx, "", []choice{{b.t("bot.show_all", nil), "list 0"}})
		if err := b.send(ctx, text, rows); err != nil {
			return err
		}
	}
	for _, f := range rest {
		// A red one that was only counted is told next time.
		if f.Severity == model.Red && !slices.ContainsFunc(shown, func(s store.StoredFinding) bool { return s.Fingerprint == f.Fingerprint }) {
			continue
		}
		if err := b.told(ctx, f); err != nil {
			return err
		}
	}
	for _, f := range pending[:separate] {
		if err := b.sendCard(ctx, f.Finding); err != nil {
			return err
		}
		if err := b.told(ctx, f); err != nil {
			return err
		}
	}
	return nil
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

func (b *Bot) told(ctx context.Context, f store.StoredFinding) error {
	err := b.Store.MarkNotified(ctx, f.Fingerprint, f.Severity)
	if errors.Is(err, store.ErrNoFinding) {
		return nil
	}
	return err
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
	saved, err := b.Store.Setting(ctx, "summary")
	if err == nil && saved == "" {
		key := "bot.not_scanned"
		if b.busy {
			key = "bot.busy"
		}
		_ = b.send(ctx, b.t(key, nil), nil)
		return
	}
	text, _, rows, reportErr := b.report(ctx)
	if err := errors.Join(err, reportErr); err != nil {
		slog.Error("make the report", "error", err)
		_ = b.send(ctx, b.t("bot.error", nil), nil)
		return
	}
	_ = b.send(ctx, text, rows)
}

// open returns the findings that the owner does not ignore, the urgent first.
func (b *Bot) open(ctx context.Context) ([]store.StoredFinding, error) {
	all, err := b.Store.Findings(ctx)
	return slices.DeleteFunc(all, func(f store.StoredFinding) bool { return f.Status == "ignored" }), err
}

// report is the text about the whole server and the findings that it names. It
// counts jobs, not vulnerabilities.
func (b *Bot) report(ctx context.Context) (text string, shown []store.StoredFinding, rows [][]telegram.Button, err error) {
	saved, err := b.Store.Setting(ctx, "summary")
	if err != nil {
		return "", nil, nil, err
	}
	last := summary{}
	if err := json.Unmarshal([]byte(saved), &last); err != nil {
		return "", nil, nil, err
	}
	list, err := b.open(ctx)
	if err != nil {
		return "", nil, nil, err
	}
	count := map[model.Severity]int{}
	for _, f := range list {
		count[f.Severity]++
	}
	jobs := list[:count[model.Red]+count[model.Yellow]]
	params := map[string]string{"server": b.Config.ServerName, "projects": number(last.Projects), "jobs": number(len(jobs)),
		"score": number(assess.Score(count[model.Red], count[model.Yellow])), "grey": number(count[model.Grey]), "icon": icon(list)}

	title, verdict := "bot.report_title", "bot.report_jobs"
	if !last.Rated {
		title = "bot.report_unrated"
	}
	if len(jobs) == 0 {
		verdict = "bot.report_no_jobs"
	}
	parts := []string{b.t(title, params), b.t(verdict, params)}
	shown = jobs[:shownOf(jobs)]
	if len(shown) > 0 {
		parts = append(parts, b.jobs(shown, 0))
	}
	if len(jobs) > len(shown) {
		parts = append(parts, b.t("bot.more", map[string]string{"count": number(len(jobs) - len(shown))}))
	}
	if count[model.Grey] > 0 {
		parts = append(parts, b.t("bot.report_grey", params))
	}
	if unknown := b.unknown(last); unknown != "" {
		parts = append(parts, unknown)
	}
	parts = append(parts, b.t("bot.report_time", map[string]string{"time": b.clock(last.At)}))
	return strings.Join(parts, "\n\n"), shown, b.listButtons(ctx, shown, 0, len(list)), nil
}

func icon(list []store.StoredFinding) string {
	if len(list) == 0 || list[0].Severity == model.Grey {
		return "🟢"
	}
	return icons[list[0].Severity]
}

// clock shows a moment in the time zone of the settings.
func (b *Bot) clock(at time.Time) string {
	place := time.Local
	if b.Config.Timezone != "" {
		if zone, err := time.LoadLocation(b.Config.Timezone); err == nil {
			place = zone
		}
	}
	return at.In(place).Format("2006-01-02 15:04")
}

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
		label := number(offset + i + 1)
		if i == 0 {
			label = b.t("bot.show_job", map[string]string{"number": label})
		}
		row = append(row, slices.Concat(b.buttons(ctx, f.Fingerprint, []choice{{label, "open"}})...)...)
		if i == 0 || len(row) == 5 || i == len(shown)-1 {
			rows = append(rows, row)
			row = nil
		}
	}
	if next := offset + len(shown); next < all {
		rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.show_more", map[string]string{"count": number(all - next)}), "list " + number(next)}})...)
	}
	return rows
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
	if last.Warnings > 0 {
		lines = append(lines, b.t("bot.warnings", map[string]string{"count": number(last.Warnings)}))
	}
	if len(lines) == 0 {
		return ""
	}
	if hidden := len(lines) - notesMost; hidden > 0 {
		lines = append(lines[:notesMost], b.t("bot.more_in_terminal", map[string]string{"count": number(hidden)}))
	}
	return b.t("bot.unknown_title", nil) + "\n" + strings.Join(lines, "\n")
}

// hidden shows the findings that the owner does not want to see. message is
// the list to change, 0 for a new one.
func (b *Bot) hidden(ctx context.Context, message int64) {
	all, err := b.Store.Findings(ctx)
	if err != nil {
		slog.Error("read the findings", "error", err)
		_ = b.send(ctx, b.t("bot.error", nil), nil)
		return
	}
	ignored := slices.DeleteFunc(all, func(f store.StoredFinding) bool { return f.Status != "ignored" })
	text, rows := b.t("bot.hidden_none", nil), [][]telegram.Button(nil)
	if len(ignored) > 0 {
		text = b.t("bot.hidden", nil) + "\n\n" + b.jobs(ignored, 0)
		for i, f := range ignored[:min(len(ignored), pageSize)] {
			label := b.t("bot.unhide", map[string]string{"number": number(i + 1)})
			rows = append(rows, b.buttons(ctx, f.Fingerprint, []choice{{label, "unhide"}})...)
		}
	}
	if message != 0 && b.Telegram.Edit(ctx, b.state.owner, message, text, rows) == nil {
		return
	}
	_ = b.send(ctx, text, rows)
}
