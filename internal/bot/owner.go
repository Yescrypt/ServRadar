package bot

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Yescrypt/serverqalqon/internal/setup"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	maxTries      = 5
	codeLength    = 8
	scanTriesMost = 2
	maxStranger   = 1000 // IDs to remember, so that nobody can fill the memory
)

// handle works on one update. Nobody but the owner gets an answer.
func (b *Bot) handle(ctx context.Context, update telegram.Update) {
	var from telegram.User
	var private bool
	switch {
	case update.Message != nil:
		from, private = update.Message.From, update.Message.Private
	case update.Callback != nil:
		from, private = update.Callback.From, update.Callback.Private
	default:
		return
	}
	switch {
	case from.IsBot || !private:
		b.logStranger(from.ID)
	case b.state.owner == 0:
		if update.Message != nil {
			b.claim(ctx, from.ID, update.Message.Text)
		}
	case from.ID != b.state.owner:
		b.logStranger(from.ID)
	case update.Message != nil:
		b.command(ctx, update.Message.Text)
	default:
		b.press(ctx, *update.Callback)
	}
}

// logStranger writes at most one line in an hour for one ID.
func (b *Bot) logStranger(id int64) {
	now := b.Now()
	for other, at := range b.strange {
		if now.Sub(at) >= time.Hour {
			delete(b.strange, other)
		}
	}
	if _, known := b.strange[id]; known || len(b.strange) >= maxStranger {
		return
	}
	b.strange[id] = now
	slog.Warn("somebody else wrote to the bot, there was no answer", "telegram_id", id)
}

// claim links the owner: the person who can read the code on the server.
func (b *Bot) claim(ctx context.Context, id int64, text string) {
	if first, _, _ := strings.Cut(strings.TrimSpace(text), " "); first == "/start" {
		b.tell(ctx, id, "bot.send_code")
		return
	}
	switch letters(text) {
	case codeLength:
	case codeLength - 2, codeLength - 1, codeLength + 1, codeLength + 2:
		b.tell(ctx, id, "bot.wrong_code") // a typing mistake must not cost a try
		return
	default:
		return
	}
	right, lang, answer := b.checkCode(ctx, text)
	if !right {
		b.tell(ctx, id, answer)
		return
	}
	b.state.owner, b.state.lang, b.state.step = id, lang, stepLanguage
	if err := b.saveState(ctx); err != nil {
		b.state.owner, b.state.step = 0, stepOwner
		slog.Error("save the owner", "error", err)
		b.tell(ctx, id, "bot.error")
		return
	}
	slog.Info("the owner is linked", "telegram_id", id)
	b.resume(ctx)
}

// tell writes to somebody whose language is not known.
func (b *Bot) tell(ctx context.Context, id int64, key string) {
	text := b.Texts.T("uz", key, nil) + "\n\n" + b.Texts.T("en", key, nil)
	if _, err := b.Telegram.Send(ctx, id, text, nil); err != nil {
		slog.Warn("a message could not be sent", "error", err)
	}
}

// letters counts letters and digits, or returns 0 for what cannot be a code.
func letters(text string) int {
	n := 0
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		} else if !unicode.IsSpace(r) && !unicode.Is(unicode.Pd, r) {
			return 0
		}
	}
	return n
}

// checkCode counts the try before it compares, so that a crash gives no free one.
func (b *Bot) checkCode(ctx context.Context, text string) (right bool, lang, answer string) {
	claim, err := setup.ReadClaim(b.Claim)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("read the code", "error", err)
		}
		return false, "", "bot.no_code"
	}
	known, err := b.Store.Setting(ctx, "claim_hash")
	saved, triesErr := b.Store.Setting(ctx, "claim_tries")
	if err := errors.Join(err, triesErr); err != nil {
		slog.Error("read the tries", "error", err)
		return false, "", "bot.error"
	}
	tries, _ := strconv.Atoi(saved)
	if known != claim.Hash {
		tries = 0 // a new code
	}
	if tries >= maxTries || !b.Now().Before(claim.ExpiresAt) {
		return false, "", "bot.no_code"
	}
	tries++
	matches := claim.Matches(text, b.Now())
	if matches {
		tries = maxTries // it works only once; the file belongs to root
	}
	err = b.Store.SaveSettings(ctx, map[string]string{"claim_hash": claim.Hash, "claim_tries": strconv.Itoa(tries)})
	switch {
	case err != nil:
		slog.Error("save the tries", "error", err)
		return false, "", "bot.error"
	case matches:
		return true, claim.Lang, ""
	case tries == maxTries:
		return false, "", "bot.no_code"
	}
	return false, "", "bot.wrong_code"
}

// resume goes on with the step where the first start or a restart left it.
func (b *Bot) resume(ctx context.Context) {
	if b.state.owner == 0 {
		slog.Info("the bot waits for its owner, see the code with: sudo serverqalqon setup --new-code")
		return
	}
	if b.Store.CorruptCopy != "" {
		if b.notify(ctx, "database", b.t("bot.database_lost", nil)) == nil {
			b.Store.CorruptCopy = ""
		}
		b.flush(ctx)
	}
	if b.state.due == dueScan && b.state.scanTries >= scanTriesMost {
		// It has ended the program each time. One by one the parts can do that
		// only once in an hour, and what they find is told.
		slog.Error("the scan does not come to its end, the checks go on one by one")
		b.scanned(ctx, true)
		return
	}
	switch b.state.step {
	case stepLanguage:
		b.askLanguage(ctx)
	case stepChannels:
		b.showChannels(ctx)
	case stepScan:
		b.firstScan(ctx)
	default:
		b.setMenu(ctx)
		if b.state.due == dueScan {
			b.startScan(ctx)
		}
	}
}

// next saves the step and goes on with it.
func (b *Bot) next(ctx context.Context, step string) {
	b.state.step = step
	if err := b.saveState(ctx); err != nil {
		slog.Error("save the step", "error", err) // after a restart it is shown again
	}
	b.resume(ctx)
}

func (b *Bot) askLanguage(ctx context.Context) {
	rows := b.buttons(ctx, "", []choice{{"🇺🇿 O'zbekcha", "lang uz"}, {"🇬🇧 English", "lang en"}})
	_ = b.send(ctx, b.Texts.T("uz", "bot.language", nil)+" / "+b.Texts.T("en", "bot.language", nil), rows)
}

// showChannels is shown once. Nothing is checked: whoever presses goes on.
func (b *Bot) showChannels(ctx context.Context) {
	if len(b.Config.Channels) == 0 {
		b.next(ctx, stepScan)
		return
	}
	rows := [][]telegram.Button{}
	for _, channel := range b.Config.Channels {
		rows = append(rows, []telegram.Button{{Text: channel.Name, URL: channel.URL}})
	}
	rows = append(rows, b.buttons(ctx, "", []choice{{b.t("start.joined", nil), "joined"}})...)
	_ = b.send(ctx, b.t("start.welcome", nil), rows)
}

func (b *Bot) firstScan(ctx context.Context) {
	b.setMenu(ctx)
	_ = b.send(ctx, b.t("bot.first_scan", nil), nil)
	b.startScan(ctx)
}
