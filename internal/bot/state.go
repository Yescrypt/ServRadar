package bot

import (
	"context"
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
	dueScan   = "scan"
	dueReport = "report"
)

// state is what the bot remembers in the settings table.
type state struct {
	owner    int64
	lang     string
	step     string
	offset   int64
	lastScan time.Time // that the owner asked for
	due      string    // what the owner still waits for: dueScan, dueReport or ""
}

func (b *Bot) loadState(ctx context.Context) error {
	values := map[string]string{}
	for _, key := range []string{"owner_id", "lang", "step", "update_offset", "last_scan", "report_due"} {
		value, err := b.Store.Setting(ctx, key)
		if err != nil {
			return err
		}
		values[key] = value
	}
	owner, _ := strconv.ParseInt(values["owner_id"], 10, 64)
	offset, _ := strconv.ParseInt(values["update_offset"], 10, 64)
	last, _ := strconv.ParseInt(values["last_scan"], 10, 64)
	b.state = state{owner: owner, lang: values["lang"], step: values["step"], offset: offset,
		lastScan: time.Unix(last, 0), due: values["report_due"]}
	// Root has written the owner into the settings file, that counts more.
	if configured := b.Config.OwnerID; configured != 0 && configured != owner {
		b.state.owner = configured
		if b.state.step == stepOwner {
			b.state.step = stepLanguage
		}
		return b.saveState(ctx)
	}
	return nil
}

func (b *Bot) saveState(ctx context.Context) error {
	return b.Store.SaveSettings(ctx, map[string]string{
		"owner_id": strconv.FormatInt(b.state.owner, 10), "lang": b.state.lang, "step": b.state.step,
		"last_scan": strconv.FormatInt(b.state.lastScan.Unix(), 10), "report_due": b.state.due,
	})
}

func (b *Bot) saveOffset(ctx context.Context, offset int64) error {
	b.state.offset = offset
	return b.Store.SaveSettings(ctx, map[string]string{"update_offset": strconv.FormatInt(offset, 10)})
}
