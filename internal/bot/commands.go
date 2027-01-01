package bot

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	scanEvery = 10 * time.Minute // how often the owner can ask for a scan
	portsTime = 30 * time.Second
	portsMost = 60 // shown lines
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

func (b *Bot) ports(ctx context.Context) {
	limited, cancel := context.WithTimeout(ctx, portsTime)
	defer cancel()
	open, complete, err := b.Server.Ports(limited)
	if err != nil {
		slog.Warn("cannot read the ports", "error", err)
		_ = b.send(ctx, b.collectorError(err), nil)
		return
	}
	lines := []string{b.t("bot.ports", nil)}
	for _, scope := range []checks.Scope{checks.ScopePublic, checks.ScopeInternal, checks.ScopeLocal} {
		some := slices.DeleteFunc(slices.Clone(open), func(p checks.OpenPort) bool { return p.Scope != scope })
		if len(some) == 0 {
			continue
		}
		lines = append(lines, "", b.t("bot.ports_"+string(scope), nil))
		for i, p := range some {
			if i == portsMost {
				lines = append(lines, b.t("bot.more", map[string]string{"count": number(len(some) - i)}))
				break
			}
			lines = append(lines, b.portLine(p))
		}
	}
	if len(open) == 0 {
		lines = append(lines, "", b.t("bot.ports_none", nil))
	}
	if !complete {
		lines = append(lines, "", b.t("bot.ports_incomplete", nil))
	}
	_ = b.send(ctx, strings.Join(lines, "\n"), nil)
}

func (b *Bot) portLine(p checks.OpenPort) string {
	params := map[string]string{"port": number(p.Port), "proto": p.Proto, "name": p.Process}
	switch {
	case p.Container != "":
		params["name"] = p.Container
		return b.t("bot.port_container", params)
	case p.Process == "":
		return b.t("bot.port_unknown", params)
	}
	return b.t("bot.port_process", params)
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
