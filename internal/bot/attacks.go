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
	attacksMost = 3                // messages in a day
	attackApart = time.Hour        // several who begin together must not be several messages

	// Many addresses with a few tries each are one attack, and one message.
	crowdGuesses = 100
	crowdSize    = 4       // of three, one has reached attackTries
	crowd        = "crowd" // stands for all of them where the told ones are kept

	usualDays  = 3 // as many must be known before something can be usual
	daysKept   = 7
	unusual    = 3 // times as much as on a usual day
	askOffEach = time.Hour
)

// attackDay is how often passwords were guessed in one day.
type attackDay struct {
	At                time.Time
	Guesses, Guessers int
}

// noteDay keeps one count for every day of the last week, also of quiet ones.
func (b *Bot) noteDay(ctx context.Context, logins model.Logins) {
	days := b.plan.AttackDays
	if len(days) > 0 {
		if age := b.Now().Sub(days[len(days)-1].At); age >= 0 && age < day {
			return
		}
	}
	days = append(days, attackDay{b.Now(), logins.Guesses, logins.Guessers})
	b.plan.AttackDays = days[max(0, len(days)-daysKept):]
	b.savePlan(ctx)
}

// isUsual: every server on the internet is tried all day long. After a few days
// that is no news any more, only the weekly message counts it. The middle one of
// the days is taken, so that one loud day does not make the next one usual.
//
// shortcut: the collector reads at most 10000 lines, a server that has more than
// 3300 tries every day only notices that there are more addresses.
func (b *Bot) isUsual(logins model.Logins) bool {
	if len(b.plan.AttackDays) < usualDays {
		return false
	}
	guesses, guessers := []int{}, []int{}
	for _, d := range b.plan.AttackDays {
		guesses, guessers = append(guesses, d.Guesses), append(guessers, d.Guessers)
	}
	slices.Sort(guesses)
	slices.Sort(guessers)
	middle := len(guesses) / 2
	return logins.Guesses <= unusual*guesses[middle] && logins.Guessers <= unusual*guessers[middle]
}

// attacker finds somebody to tell about: the most active one that is at it now.
// The key says whether that was told already.
func (b *Bot) attacker(logins model.Logins) (f model.FailedLogins, key string, found bool) {
	if _, told := b.plan.Attacks[crowd]; told || len(b.plan.Attacks) >= attacksMost {
		return f, "", false
	}
	for _, at := range b.plan.Attacks {
		if b.Now().Sub(at) < attackApart {
			return f, "", false
		}
	}
	many := logins.Guesses >= crowdGuesses && logins.Guessers >= crowdSize
	i := slices.IndexFunc(logins.Failed, func(f model.FailedLogins) bool {
		_, told := b.plan.Attacks[model.Network(f.IP)]
		return b.Now().Sub(f.Last).Abs() < attackFresh && (many && f.Passwords > 0 || !told && f.Passwords >= attackTries)
	})
	if i < 0 {
		return f, "", false
	}
	if key = model.Network(logins.Failed[i].IP); many {
		key = crowd
	}
	return logins.Failed[i], key, true
}

// newAttack tells who is guessing passwords now, and where from. Those who begin
// at the same time are in /who, and the next one is told after an hour.
func (b *Bot) newAttack(ctx context.Context, logins model.Logins, warnings []string) {
	b.noteDay(ctx, logins)
	maps.DeleteFunc(b.plan.Attacks, func(_ string, at time.Time) bool { age := b.Now().Sub(at); return age < 0 || age >= day })
	f, key, found := b.attacker(logins)
	if !found || b.isUsual(logins) {
		return
	}
	if age := b.Now().Sub(b.passwordsOff); age >= 0 && age < askOffEach {
		return
	}
	b.start(ctx, &b.attackBusy, ipTime, func(limited context.Context) func() {
		if b.Server.PasswordsOff(limited) { // no password is the right one, so nobody needs to know now
			return func() { b.passwordsOff = b.Now() }
		}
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
			text := "bot.attack"
			if key == crowd {
				text = "bot.attack_crowd"
			}
			parts := []string{b.t(text, map[string]string{"server": b.Config.ServerName, "ip": b.address(f.IP), "count": number(f.Passwords), "time": b.clock(f.Last),
				"guesses": number(logins.Guesses), "guessers": number(logins.Guessers)}),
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
			if key == crowd { // the next ones can be looked at with one press
				others := []string{}
				for _, other := range logins.Failed {
					if other.Passwords > 0 && other.IP != f.IP && len(others) < 2 {
						others = append(others, other.IP)
					}
				}
				rows = append(rows, b.addressButtons(ctx, others)...)
			}
			parts = append(parts, b.t("bot.attack_fix", nil))
			if key == crowd || len(b.plan.Attacks) == attacksMost-1 {
				parts = append(parts, b.t("bot.attack_last", nil))
			}
			if err := b.add(ctx, "attack "+key, news, waiting{About: aboutText, Text: strings.Join(parts, "\n\n"), Rows: rows}); err != nil {
				slog.Error("save a message", "error", err)
				return
			}
			if b.plan.Attacks == nil {
				b.plan.Attacks = map[string]time.Time{}
			}
			b.plan.Attacks[key] = b.Now()
			b.savePlan(ctx)
			b.flush(ctx)
		}
	})
}

// weeklyAttacks is the line of the weekly message about guessed passwords.
func (b *Bot) weeklyAttacks() string {
	guesses, guessers := 0, 0
	for _, d := range b.plan.AttackDays {
		if age := b.Now().Sub(d.At); age >= 0 && age < week {
			guesses, guessers = guesses+d.Guesses, max(guessers, d.Guessers)
		}
	}
	if guesses == 0 {
		return ""
	}
	return b.t("bot.weekly_attacks", map[string]string{"guesses": number(guesses), "guessers": number(guessers)})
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
