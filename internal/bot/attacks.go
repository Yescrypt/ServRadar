package bot

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	attackTries = 30               // wrong passwords in a day; nobody mistypes that often
	attackFresh = 15 * time.Minute // older ones are only in /who
	attacksMost = 3                // messages in a day: every server on the internet is tried all the time
)

// newAttack tells who is guessing passwords now, and where from. One at a time:
// the next one comes with the next check.
func (b *Bot) newAttack(ctx context.Context, logins model.Logins, warnings []string) {
	maps.DeleteFunc(b.plan.Attacks, func(_ string, at time.Time) bool { age := b.Now().Sub(at); return age < 0 || age >= day })
	if len(b.plan.Attacks) >= attacksMost {
		return
	}
	i := slices.IndexFunc(logins.Failed, func(f model.FailedLogins) bool { // the most active first
		_, told := b.plan.Attacks[model.Network(f.IP)]
		return !told && f.Count >= attackTries && b.Now().Sub(f.Last).Abs() < attackFresh
	})
	if i < 0 {
		return
	}
	f := logins.Failed[i]
	b.start(ctx, &b.attackBusy, ipTime, func(limited context.Context) func() {
		info, infoErr := feeds.IPInfo{}, feeds.ErrNotPublic
		ip, err := netip.ParseAddr(f.IP) // "this server" is no address
		if err == nil {
			info, infoErr = b.Server.IPInfo(limited, ip)
		}
		lists, blockErr := b.askBlocker(limited, blocker.Request{Op: blocker.OpList})
		return func() {
			if infoErr != nil && !errors.Is(infoErr, feeds.ErrNotPublic) {
				slog.Warn("nothing is known about an address", "error", infoErr)
			}
			parts := []string{b.t("bot.attack", map[string]string{"server": b.Config.ServerName, "ip": b.address(f.IP), "count": number(f.Count), "time": b.clock(f.Last)}),
				strings.Join(b.placeLines(info, infoErr), "\n")}
			if key := gotIn(f.IP, logins, warnings); key != "" {
				parts = append(parts, b.t(key, nil))
			}
			rows := [][]telegram.Button(nil)
			if err == nil && model.Outside(ip) {
				state, buttons := b.blockState(ctx, ip.String(), lists, blockErr)
				if state != "" {
					parts = append(parts, state)
				}
				rows = append(b.linkButtons(ip.String(), info), buttons...)
			}
			if len(b.plan.Attacks) == attacksMost-1 {
				parts = append(parts, b.t("bot.attack_last", nil))
			}
			network := model.Network(f.IP)
			if err := b.add(ctx, "attack "+network, news, waiting{About: aboutText, Text: strings.Join(parts, "\n\n"), Rows: rows}); err != nil {
				slog.Error("save a message", "error", err)
				return
			}
			if b.plan.Attacks == nil {
				b.plan.Attacks = map[string]time.Time{}
			}
			b.plan.Attacks[network] = b.Now()
			b.savePlan(ctx)
			b.flush(ctx)
		}
	})
}

// gotIn says whether somebody has logged in from there, or nothing when that is
// not known for sure.
func gotIn(ip string, logins model.Logins, warnings []string) string {
	if slices.ContainsFunc(logins.Accepted, func(l model.Login) bool { return model.Network(l.IP) == model.Network(ip) }) {
		return "bot.attack_got_in"
	}
	harmless := []string{collector.WarnFailedCut, collector.WarnFailedUnknown, collector.WarnShellsUnknown}
	if slices.ContainsFunc(warnings, func(w string) bool { return !slices.Contains(harmless, w) }) {
		return ""
	}
	return "bot.attack_outside"
}

// linkButtons open pages about an address in the browser of the owner. What
// kind of device it is can be seen at Shodan, when Shodan has seen it.
func (b *Bot) linkButtons(ip string, info feeds.IPInfo) [][]telegram.Button {
	first := []telegram.Button{}
	if info.Point != "" {
		first = append(first, telegram.Button{Text: b.t("bot.button_map", nil), URL: "https://www.google.com/maps?q=" + info.Point})
	}
	first = append(first, telegram.Button{Text: "📄 Whois", URL: "https://www.whois.com/whois/" + ip})
	return [][]telegram.Button{first, {{Text: b.t("bot.button_device", nil), URL: "https://www.shodan.io/host/" + ip},
		{Text: b.t("bot.button_reports", nil), URL: "https://www.abuseipdb.com/check/" + ip}}}
}
