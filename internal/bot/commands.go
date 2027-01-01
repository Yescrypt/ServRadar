package bot

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	scanEvery = 10 * time.Minute // how often the owner can ask for a scan
	portsTime = 30 * time.Second
)

// commands: both names always work, the menu shows those of one language.
var commands = []struct{ uz, en string }{
	{"holat", "status"}, {"tekshir", "scan"}, {"port", "ports"}, {"kim", "who"},
	{"blok", "blocks"}, {"ip", "ip"},
	{"yashirin", "hidden"}, {"til", "language"}, {"yordam", "help"},
}

func (b *Bot) setMenu(ctx context.Context) {
	menu := []telegram.Command{}
	for _, c := range commands {
		name := c.en
		if b.lang() == "uz" {
			name = c.uz
		}
		menu = append(menu, telegram.Command{Command: name, Description: b.t("bot.menu_"+c.en, nil)})
	}
	if err := b.Telegram.SetCommands(ctx, menu, ""); err != nil {
		slog.Warn("the menu could not be set", "error", err)
	}
}

func (b *Bot) command(ctx context.Context, text string) {
	if b.state.step == stepLanguage || b.state.step == stepChannels {
		b.resume(ctx) // the buttons may have scrolled away
		return
	}
	name, rest, _ := strings.Cut(strings.TrimSpace(text), " ")
	name, _, _ = strings.Cut(strings.ToLower(name), "@")
	switch name {
	case "/start", "/holat", "/status":
		b.status(ctx)
	case "/tekshir", "/scan":
		b.scanNow(ctx)
	case "/port", "/ports":
		if rest = strings.TrimSpace(rest); rest != "" {
			b.askPort(ctx, rest)
			return
		}
		b.ports(ctx)
	case "/kim", "/who":
		b.who(ctx)
	case "/blok", "/blocks":
		b.blocks(ctx)
	case "/ip":
		b.askAddress(ctx, rest)
	case "/yashirin", "/hidden":
		b.hidden(ctx, 0, 0)
	case "/til", "/language":
		b.askLanguage(ctx)
	case "/yordam", "/help":
		_ = b.send(ctx, b.t("bot.help", nil), nil)
	default:
		if _, err := strconv.Atoi(name); err == nil {
			b.askPort(ctx, name) // the list of ports asks for a number
			return
		}
		_ = b.send(ctx, b.t("bot.unknown_command", nil), nil)
	}
}

func (b *Bot) scanNow(ctx context.Context) {
	past := b.Now().Sub(b.state.lastScan)
	switch {
	case b.busy:
		_ = b.send(ctx, b.t("bot.busy", nil), nil)
	case past >= 0 && past < scanEvery: // below zero: the clock was changed
		minutes := int((scanEvery - past + time.Minute - 1) / time.Minute)
		_ = b.send(ctx, b.t("bot.scan_wait", map[string]string{"minutes": number(minutes)}), nil)
	default:
		_ = b.send(ctx, b.t("bot.scanning", nil), nil)
		b.state.scanTries = 0
		b.startScan(ctx)
	}
}

func (b *Bot) collectorError(err error) string {
	switch {
	case errors.Is(err, collectclient.ErrBusy):
		return b.t("scan.collector_busy", nil)
	case errors.Is(err, collectclient.ErrNotReachable):
		return b.t("bot.no_collector", nil)
	}
	return b.t("bot.error", nil)
}
