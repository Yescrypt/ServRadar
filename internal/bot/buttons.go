package bot

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/servradar/internal/model"
	"github.com/Yescrypt/servradar/internal/scan"
	"github.com/Yescrypt/servradar/internal/store"
	"github.com/Yescrypt/servradar/internal/telegram"
)

const snoozeTime = 24 * time.Hour

// choice is one button: its text and what it does.
type choice struct{ text, action string }

// buttons saves one row of buttons. Telegram only gets random IDs.
func (b *Bot) buttons(ctx context.Context, fingerprint string, choices []choice) [][]telegram.Button {
	saved := []store.Button{}
	for _, c := range choices {
		saved = append(saved, store.Button{Fingerprint: fingerprint, Action: c.action})
	}
	ids, err := b.Store.AddButtons(ctx, b.Now(), saved...)
	if err != nil {
		slog.Error("save the buttons", "error", err) // the text is worth more than nothing
		return nil
	}
	row := []telegram.Button{}
	for i, c := range choices {
		row = append(row, telegram.Button{Text: c.text, Data: ids[i]})
	}
	return [][]telegram.Button{row}
}

// press handles a button. Telegram shows a waiting sign until it is answered.
func (b *Bot) press(ctx context.Context, c telegram.Callback) {
	hint := ""
	err := b.act(ctx, c)
	switch {
	case errors.Is(err, store.ErrOldButton), errors.Is(err, store.ErrNoFinding):
		hint = b.t("bot.old_button", nil)
	case errors.Is(err, errBusy):
		hint = b.t("bot.busy", nil)
	case err != nil:
		slog.Error("a button failed", "error", err)
		hint = b.t("bot.error", nil)
	}
	if err := b.Telegram.Answer(ctx, c.ID, hint); err != nil {
		slog.Warn("a button could not be answered", "error", err)
	}
}

var errBusy = errors.New("another check runs")

func (b *Bot) act(ctx context.Context, c telegram.Callback) error {
	button, err := b.Store.FindButton(ctx, c.Data)
	if err != nil {
		return err
	}
	action, value, _ := strings.Cut(button.Action, " ")
	// These only show something, they can be pressed again.
	switch action {
	case "open":
		f, err := b.Store.Finding(ctx, button.Fingerprint)
		if err != nil {
			return err
		}
		return b.sendCard(ctx, f.Finding)
	case "list":
		offset, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		return b.list(ctx, offset)
	}
	if action == "done" && b.busy {
		return errBusy // it can be pressed again
	}
	if err := b.Store.UseButton(ctx, c.Data, b.Now()); err != nil {
		return err
	}
	switch action {
	case "lang":
		return b.setLanguage(ctx, value)
	case "joined":
		if b.state.step == stepChannels {
			b.next(ctx, stepScan)
		}
		return nil
	}
	f, err := b.Store.Finding(ctx, button.Fingerprint)
	if err != nil {
		return err
	}
	return b.actOn(ctx, action, f.Finding, c.MessageID)
}

func (b *Bot) setLanguage(ctx context.Context, lang string) error {
	b.state.lang = lang
	if b.state.step == stepLanguage {
		b.next(ctx, stepChannels)
		return nil
	}
	if err := b.saveState(ctx); err != nil {
		return err
	}
	b.setMenu(ctx)
	return b.send(ctx, b.t("bot.language_set", nil), nil)
}

// actOn changes the message of a finding: it always shows one state.
func (b *Bot) actOn(ctx context.Context, action string, f model.Finding, message int64) error {
	switch action {
	case "commands":
		return b.show(ctx, message, f, b.commandsText(f), b.buttons(ctx, f.Fingerprint,
			[]choice{{b.t("bot.button_done", nil), "done"}, {b.t("bot.button_back", nil), "back"}}))
	case "back":
		return b.showCard(ctx, message, f, "")
	case "done":
		return b.recheck(ctx, message, f)
	case "snooze":
		if err := b.Store.SnoozeFinding(ctx, f.Fingerprint, b.Now().Add(snoozeTime)); err != nil {
			return err
		}
		return b.show(ctx, message, f, b.t("bot.snoozed", nil)+"\n\n"+b.head(f), nil)
	case "ignore":
		return b.show(ctx, message, f, b.head(f)+"\n\n"+b.t("bot.ignore_sure", nil), b.buttons(ctx, f.Fingerprint,
			[]choice{{b.t("bot.button_yes", nil), "ignore_yes"}, {b.t("bot.button_no", nil), "back"}}))
	case "ignore_yes":
		if err := b.Store.IgnoreFinding(ctx, f.Fingerprint); err != nil {
			return err
		}
		return b.show(ctx, message, f, b.t("bot.ignored", nil), nil)
	case "unhide":
		if err := b.Store.ShowFinding(ctx, f.Fingerprint); err != nil {
			return err
		}
		b.hidden(ctx, message)
		return nil
	}
	return errors.New("unknown action " + action)
}

func (b *Bot) recheck(ctx context.Context, message int64, f model.Finding) error {
	started := b.start(ctx, recheckTime, func(limited context.Context) func() {
		checked, err := b.Server.Recheck(limited, f)
		return func() { b.rechecked(ctx, message, f, checked, err) }
	})
	if !started {
		return errBusy
	}
	// With its buttons: a restart in the middle must not leave a dead message.
	return b.showCard(ctx, message, f, b.t("bot.checking", nil))
}

func (b *Bot) rechecked(ctx context.Context, message int64, f model.Finding, checked *scan.Checked, err error) {
	switch {
	case err != nil:
		slog.Error("the check of one finding failed", "error", err)
		err = b.showCard(ctx, message, f, b.t("bot.check_failed", nil))
	case checked.Outcome == scan.Solved && checked.MayRunOld:
		if err = b.replace(ctx, message, b.t("bot.solved_restart", nil)); err == nil {
			err = b.Store.SetMessage(ctx, f.Fingerprint, 0)
		}
	case checked.Outcome == scan.Solved:
		err = b.cleanSolved(ctx)
	case checked.Outcome == scan.Restart:
		err = b.showCard(ctx, message, f, b.t("bot.restart", nil))
	case checked.Outcome == scan.Still && f.Kind == model.KindPackage:
		err = b.showCard(ctx, message, checked.Finding, b.t("bot.still_version", map[string]string{"current": checked.Finding.Current}))
	case checked.Outcome == scan.Still:
		err = b.showCard(ctx, message, checked.Finding, b.t("bot.still", nil))
	default:
		reasons := b.unknown(summary{Notes: checked.Notes})
		err = b.showCard(ctx, message, f, strings.TrimSpace(b.t("bot.check_unknown", nil)+"\n"+reasons))
	}
	if err != nil {
		slog.Warn("the result of the check could not be shown", "error", err)
	}
}

// sendCard sends a finding as a new message. Only the newest message of a
// finding has the details.
func (b *Bot) sendCard(ctx context.Context, f model.Finding) error {
	old, err := b.Store.Message(ctx, f.Fingerprint)
	if err != nil {
		return err
	}
	id, err := b.sendID(ctx, b.card(f, ""), b.cardButtons(ctx, f))
	if err != nil {
		return err
	}
	if err := b.Store.SetMessage(ctx, f.Fingerprint, id); err != nil {
		return err
	}
	if old != 0 {
		if err := b.replace(ctx, old, b.t("bot.moved", nil)); err != nil {
			slog.Warn("an old message could not be changed", "error", err)
		}
	}
	return nil
}

func (b *Bot) showCard(ctx context.Context, message int64, f model.Finding, notice string) error {
	return b.show(ctx, message, f, b.card(f, notice), b.cardButtons(ctx, f))
}

// show changes the message of a finding and remembers that it is this one.
func (b *Bot) show(ctx context.Context, message int64, f model.Finding, text string, rows [][]telegram.Button) error {
	if message == 0 { // Telegram did not say which one
		id, err := b.sendID(ctx, text, rows)
		if err != nil {
			return err
		}
		return b.Store.SetMessage(ctx, f.Fingerprint, id)
	}
	if parts := telegram.Split(text); len(parts) > 1 {
		text = parts[0] // the texts are made to fit, see TestTextsFit
	}
	if err := b.Telegram.Edit(ctx, b.state.owner, message, text, rows); err != nil {
		return err
	}
	return b.Store.SetMessage(ctx, f.Fingerprint, message)
}

func (b *Bot) cardButtons(ctx context.Context, f model.Finding) [][]telegram.Button {
	first := []choice{{b.t("bot.button_done", nil), "done"}}
	if f.Kind == model.KindPackage { // the texts of the others have their commands inside
		first = append([]choice{{b.t("bot.button_commands", nil), "commands"}}, first...)
	}
	return append(b.buttons(ctx, f.Fingerprint, first),
		b.buttons(ctx, f.Fingerprint, []choice{{b.t("bot.button_snooze", nil), "snooze"}, {b.t("bot.button_ignore", nil), "ignore"}})...)
}
