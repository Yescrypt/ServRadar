package bot

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	blockerTime  = 15 * time.Second
	blockerCheck = 10 * time.Minute
	blocksShown  = 20 // in each list, with a button
)

func (b *Bot) askBlocker(ctx context.Context, r blocker.Request) (blocker.Lists, error) {
	limited, cancel := context.WithTimeout(ctx, blockerTime)
	defer cancel()
	return b.Server.Blocker(limited, r)
}

// checkBlocker makes sure that what is shown as blocked really is: the blocker
// sets its rules again for every answer. It tells after the second failure, one
// alone can be an upgrade.
func (b *Bot) checkBlocker(ctx context.Context) {
	if wait := b.blockerNext.Sub(b.Now()); b.state.step != stepDone || wait > 0 && wait <= blockerCheck {
		return
	}
	b.start(ctx, &b.blockerBusy, blockerTime, func(limited context.Context) func() {
		_, err := b.askBlocker(limited, blocker.Request{Op: blocker.OpList})
		return func() {
			b.blockerNext = b.Now().Add(blockerCheck)
			if err == nil || errors.Is(err, blocker.ErrOff) {
				b.blockerFailed = 0
				return
			}
			slog.Warn("the blocker does not answer", "error", err)
			b.blockerFailed++
			if age := b.Now().Sub(b.blockerTold); b.blockerFailed < 2 || age >= 0 && age < day {
				return
			}
			if b.notify(ctx, "blocker", b.t("bot.block_broken", map[string]string{"server": b.Config.ServerName})) == nil {
				b.blockerTold = b.Now()
			}
		}
	})
}

// blockState tells in the card of an address whether it is blocked, and has the
// buttons that change it. The blocker itself refuses what must not be.
func (b *Bot) blockState(ctx context.Context, ip string, lists blocker.Lists, err error) (string, [][]telegram.Button) {
	shown := model.Network(ip)
	if errors.Is(err, blocker.ErrOff) {
		return b.t("bot.block_off", nil), nil
	}
	if err != nil {
		slog.Warn("the blocker does not answer", "error", err)
		return b.t("bot.block_error_failed", nil), nil
	}
	one := func(text, action string) [][]telegram.Button {
		return b.buttons(ctx, "", []choice{{b.t(text, map[string]string{"ip": shown}), action + " " + ip}})
	}
	if slices.ContainsFunc(lists.Pinned, func(p string) bool { return model.Network(p) == shown }) {
		return b.t("bot.block_is_pinned", nil), nil
	}
	if slices.Contains(lists.Allowed, shown) {
		return b.t("bot.block_is_allowed", nil), one("bot.button_disallow", "disallow")
	}
	for _, block := range lists.Blocked {
		if block.IP == shown {
			return b.t("bot.block_is_blocked", map[string]string{"until": b.clock(block.Until)}), one("bot.button_unblock", "unblock")
		}
	}
	return "", append(one("bot.button_block", "block"), one("bot.button_allow", "allow")...)
}

// changeBlock handles the buttons about blocking. The address comes from our own
// database and not from Telegram, and the blocker looks at it again.
func (b *Bot) changeBlock(ctx context.Context, action, value string) error {
	length := ""
	if action == "block_for" {
		length, value, _ = strings.Cut(value, " ")
	}
	ip := strings.TrimSuffix(value, "/64")
	if _, err := netip.ParseAddr(ip); err != nil {
		return err
	}
	if action == "block" {
		return b.askLength(ctx, ip)
	}
	op := action
	if action == "block_for" {
		op = blocker.OpBlock
	}
	lists, err := b.askBlocker(ctx, blocker.Request{Op: op, IP: ip, For: length})
	if err != nil {
		return b.send(ctx, b.blockError(err), nil)
	}
	shown := model.Network(ip)
	params := map[string]string{"ip": shown}
	for _, block := range lists.Blocked {
		if block.IP == shown {
			params["until"] = b.clock(block.Until)
		}
	}
	var rows [][]telegram.Button
	if action == "block_for" {
		rows = b.buttons(ctx, "", []choice{{b.t("bot.button_unblock", params), "unblock " + ip}})
	}
	return b.send(ctx, b.t("bot.block_done_"+op, params), rows)
}

// askLength asks for how long, and that is also the question whether to do it.
func (b *Bot) askLength(ctx context.Context, ip string) error {
	started := b.start(ctx, &b.ipBusy, ipTime, func(limited context.Context) func() {
		logins, warnings, err := b.Server.Logins(limited)
		return func() {
			shown := model.Network(ip)
			text := b.t("bot.block_sure", map[string]string{"ip": shown})
			came := slices.ContainsFunc(logins.Accepted, func(l model.Login) bool { return model.Network(l.IP) == shown })
			switch {
			case came:
				text += "\n\n" + b.t("bot.block_sure_came", nil)
			case err != nil || len(warnings) > 0:
				text += "\n\n" + b.t("bot.block_sure_unknown", nil)
			}
			choices := []choice{}
			for _, length := range []string{"hour", "day", "week"} {
				choices = append(choices, choice{b.t("bot.button_block_"+length, nil), "block_for " + length + " " + ip})
			}
			_ = b.send(ctx, text, b.buttons(ctx, "", choices))
		}
	})
	if !started {
		return errBusy
	}
	return nil
}

func (b *Bot) blockError(err error) string {
	var refusal blocker.Refusal
	switch {
	case errors.Is(err, blocker.ErrOff):
		return b.t("bot.block_off", nil)
	case errors.As(err, &refusal) && slices.Contains(blocker.Refusals, refusal):
		return b.t("bot.block_error_"+string(refusal), nil)
	}
	slog.Warn("the blocker failed", "error", err)
	return b.t("bot.block_error_failed", nil)
}

// blocks answers /blocks.
func (b *Bot) blocks(ctx context.Context) {
	lists, err := b.askBlocker(ctx, blocker.Request{Op: blocker.OpList})
	if err != nil {
		_ = b.send(ctx, b.blockError(err), nil)
		return
	}
	lines, rows := []string{b.t("bot.blocks_title", nil)}, [][]telegram.Button{}
	more := func(all int) {
		if all > blocksShown {
			lines = append(lines, b.t("bot.more", map[string]string{"count": number(all - blocksShown)}))
		}
	}
	for _, block := range lists.Blocked[:min(len(lists.Blocked), blocksShown)] {
		lines = append(lines, b.t("bot.blocks_line", map[string]string{"ip": block.IP, "until": b.clock(block.Until)}))
		rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.button_unblock", map[string]string{"ip": block.IP}), "unblock " + block.IP}})...)
	}
	more(len(lists.Blocked))
	if len(lists.Blocked) == 0 {
		lines = append(lines, b.t("bot.blocks_none", nil))
	}
	lines = append(lines, "", b.t("bot.blocks_allowed", nil))
	for _, ip := range lists.Pinned[:min(len(lists.Pinned), blocksShown)] {
		lines = append(lines, b.t("bot.blocks_pinned_line", map[string]string{"ip": ip}))
	}
	more(len(lists.Pinned))
	for _, ip := range lists.Allowed[:min(len(lists.Allowed), blocksShown)] {
		lines = append(lines, b.t("bot.blocks_allowed_line", map[string]string{"ip": ip}))
		rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.button_disallow", map[string]string{"ip": ip}), "disallow " + ip}})...)
	}
	more(len(lists.Allowed))
	lines = append(lines, "", b.t("bot.blocks_note", nil))
	_ = b.send(ctx, strings.Join(lines, "\n"), rows)
}

// askAddress answers /ip with an address that the owner typed.
func (b *Bot) askAddress(ctx context.Context, text string) {
	ip, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil || ip.Zone() != "" {
		_ = b.send(ctx, b.t("bot.ip_usage", nil), nil)
		return
	}
	if err := b.aboutIP(ctx, ip.Unmap().String()); err != nil {
		_ = b.send(ctx, b.t("bot.busy", nil), nil)
	}
}
