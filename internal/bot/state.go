package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Steps of the first start, in this order. The step is saved, so a reboot in
// the middle goes on where it stopped.
const (
	stepOwner    = "" // nobody has sent the code yet
	stepLanguage = "language"
	stepChannels = "channels"
	stepScan     = "scan" // the first report is not sent yet
	stepDone     = "done"
)

// What the owner waits for. It is saved, so a restart does not lose it.
const (
	dueScan = "scan"
)

// state is what the bot remembers in the settings table.
type state struct {
	owner     int64
	lang      string
	step      string
	bot       int64 // its ID: another bot counts its updates anew
	offset    int64
	offsetAt  time.Time
	lastScan  time.Time // that the owner asked for
	due       string    // dueScan while the owner waits for a scan, else ""
	scanTries int       // how often that scan was started
	alive     time.Time // zero after a goodbye
	// The message that told about the stop, 0 when there was none.
	stoppedMessage int64
	stoppedAt      time.Time
}

func (b *Bot) loadState(ctx context.Context) error {
	values := map[string]string{}
	for _, key := range []string{"owner_id", "lang", "step", "bot_id", "update_offset", "update_offset_at", "last_scan", "report_due", "scan_tries",
		"alive", "stopped_message", "stopped_at"} {
		value, err := b.Store.Setting(ctx, key)
		if err != nil {
			return err
		}
		values[key] = value
	}
	owner, _ := strconv.ParseInt(values["owner_id"], 10, 64)
	offset, _ := strconv.ParseInt(values["update_offset"], 10, 64)
	offsetAt, _ := strconv.ParseInt(values["update_offset_at"], 10, 64)
	id, _ := strconv.ParseInt(values["bot_id"], 10, 64)
	last, _ := strconv.ParseInt(values["last_scan"], 10, 64)
	b.state = state{owner: owner, lang: values["lang"], step: values["step"],
		bot: id, offset: offset, offsetAt: time.Unix(offsetAt, 0),
		lastScan: time.Unix(last, 0), due: values["report_due"]}
	b.state.scanTries, _ = strconv.Atoi(values["scan_tries"])
	if alive, _ := strconv.ParseInt(values["alive"], 10, 64); alive != 0 {
		b.state.alive = time.Unix(alive, 0)
	}
	b.state.stoppedMessage, _ = strconv.ParseInt(values["stopped_message"], 10, 64)
	stoppedAt, _ := strconv.ParseInt(values["stopped_at"], 10, 64)
	b.state.stoppedAt = time.Unix(stoppedAt, 0)
	// Root has written the owner into the settings file, that counts more.
	if b.Store.CorruptCopy == "" && owner == 0 {
		// The program may have ended after the database was moved and before the
		// owner was saved again.
		if copies, _ := filepath.Glob(filepath.Join(filepath.Dir(b.Owner), "*.db.corrupt-*")); len(copies) > 0 {
			b.Store.CorruptCopy = copies[len(copies)-1]
		}
	}
	if configured := b.Config.OwnerID; configured != 0 && configured != owner {
		if saved, err := b.readOwner(); b.Store.CorruptCopy != "" && err == nil && saved.Owner == configured && saved.Lang != "" {
			return b.restoreOwner(ctx) // he need not choose a language again
		}
		if err := b.Store.ForgetTold(ctx); err != nil {
			return err
		}
		b.state.owner, b.state.step, b.state.due, b.state.stoppedMessage = configured, stepLanguage, "", 0
		return b.saveState(ctx)
	}
	if b.state.owner == 0 && b.Store.CorruptCopy != "" {
		return b.restoreOwner(ctx)
	}
	return nil
}

// ownerCopy is the content of the file Bot.Owner.
type ownerCopy struct {
	Owner int64
	Lang  string
}

// restoreOwner links the owner again after the database was damaged. Without
// it nobody could be told that, nor about any urgent finding.
func (b *Bot) restoreOwner(ctx context.Context) error {
	saved, err := b.readOwner()
	if err != nil || saved.Owner == 0 {
		slog.Error("the database was damaged and the owner is not known any more, run: sudo serverqalqon setup --new-code", "error", err)
		return nil
	}
	b.state.owner, b.state.lang, b.state.step, b.state.due = saved.Owner, saved.Lang, stepDone, dueScan
	return b.saveState(ctx)
}

func (b *Bot) readOwner() (saved ownerCopy, err error) {
	raw, err := os.ReadFile(b.Owner)
	if err == nil {
		err = json.Unmarshal(raw, &saved)
	}
	return saved, err
}

// copyOwner replaces the file as a whole or not at all.
func (b *Bot) copyOwner() error {
	raw, err := json.Marshal(ownerCopy{Owner: b.state.owner, Lang: b.state.lang})
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(b.Owner); err == nil && bytes.Equal(old, raw) {
		return nil
	}
	if err := os.WriteFile(b.Owner+".new", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(b.Owner+".new", b.Owner)
}

func (b *Bot) saveState(ctx context.Context) error {
	if b.state.owner != 0 {
		if err := b.copyOwner(); err != nil {
			slog.Warn("the copy of the owner could not be written", "error", err)
		}
	}
	return b.Store.SaveSettings(ctx, map[string]string{
		"owner_id": strconv.FormatInt(b.state.owner, 10), "lang": b.state.lang, "step": b.state.step,
		"last_scan": strconv.FormatInt(b.state.lastScan.Unix(), 10), "report_due": b.state.due,
		"scan_tries": strconv.Itoa(b.state.scanTries),
	})
}

func (b *Bot) saveOffset(ctx context.Context, offset int64) error {
	b.state.offset, b.state.offsetAt = offset, b.Now()
	return b.Store.SaveSettings(ctx, map[string]string{"update_offset": strconv.FormatInt(offset, 10),
		"update_offset_at": strconv.FormatInt(b.state.offsetAt.Unix(), 10)})
}

// offset is where to go on. After a week without updates Telegram takes a
// random number for the next one. If it was lower than our offset, the bot
// would never see it, so an old offset is dropped: Telegram keeps nothing
// longer than a day, so nothing comes twice.
func (b *Bot) offset() int64 {
	if age := b.Now().Sub(b.state.offsetAt); age < 0 || age > 5*24*time.Hour {
		return 0
	}
	return b.state.offset
}

// know drops the offset when the token belongs to another bot than before.
func (b *Bot) know(ctx context.Context, id int64) error {
	if b.state.bot == id {
		return nil
	}
	if b.state.bot != 0 {
		if err := b.Store.ForgetMessages(ctx); err != nil {
			return err
		}
		b.state.stoppedMessage = 0
	}
	b.state.bot, b.state.offset = id, 0
	return b.Store.SaveSettings(ctx, map[string]string{"bot_id": strconv.FormatInt(id, 10), "update_offset": "0",
		"stopped_message": strconv.FormatInt(b.state.stoppedMessage, 10)})
}
