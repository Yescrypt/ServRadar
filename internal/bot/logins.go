package bot

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	loginsEvery  = 2 * time.Minute
	loginsTime   = 3 * time.Minute // it can wait for a search of projects
	loginsMost   = 10              // messages in a day, beside the red ones
	knownMost    = 2000
	knownAge     = 90 * day
	failedDanger = 5 // more wrong tries than this, and then a login
	whoMost      = 10
	whoFailed    = 5
	shellsMost   = 5 // for each user in a day
	ipTime       = time.Minute
)

// loginPlan is what is known about the logins so far.
type loginPlan struct {
	Newest time.Time            // everything up to it was handled
	Known  map[string]time.Time // when a user came from an address the last time
	Danger map[string]time.Time // when a red message was sent about them
	Told   []time.Time          // messages of the last day
	More   int                  // logins without a message of their own
	MoreAt time.Time
}

// startLogins asks beside everything else: a search of projects can take long.
func (b *Bot) startLogins(ctx context.Context) {
	if b.state.step != stepDone || !b.Config.Checks.Logins || b.loginsBusy {
		return
	}
	if wait := b.loginsNext.Sub(b.Now()); wait > 0 && wait <= loginsEvery {
		return
	}
	b.loginsNext = b.Now().Add(loginsEvery)
	b.start(ctx, &b.loginsBusy, loginsTime, func(limited context.Context) func() {
		logins, warnings, err := b.Server.Logins(limited)
		return func() {
			if err == nil {
				err = b.newShells(ctx, logins.Shells)
			}
			if err == nil && len(logins.Accepted) == 0 && slices.Contains(warnings, collector.WarnLoginsUnknown) {
				err = errors.New(collector.WarnLoginsUnknown) // not the same as nobody
			}
			if err == nil {
				err = b.newLogins(ctx, logins)
			}
			if err != nil && ctx.Err() == nil {
				slog.Warn("the logins are not known", "error", err)
			}
			b.flush(ctx)
		}
	})
}

// place is a user and where he came from. One customer has a whole /64.
func place(l model.Login) string {
	if ip, err := netip.ParseAddr(l.IP); err == nil && ip.Is6() {
		network, _ := ip.Prefix(64)
		return l.User + " " + network.String()
	}
	return l.User + " " + l.IP
}

func (b *Bot) newLogins(ctx context.Context, logins model.Logins) error {
	now := b.Now()
	p := &loginPlan{Known: map[string]time.Time{}, Danger: map[string]time.Time{}}
	first := b.plan.Logins == nil
	if !first { // a copy: after an error nothing may count as told
		old := b.plan.Logins
		p = &loginPlan{Newest: old.Newest, Told: slices.Clone(old.Told), More: old.More, MoreAt: old.MoreAt}
		if p.Known = maps.Clone(old.Known); p.Known == nil {
			p.Known = map[string]time.Time{}
		}
		if p.Danger = maps.Clone(old.Danger); p.Danger == nil {
			p.Danger = map[string]time.Time{}
		}
	}
	if p.Newest.After(now) { // the clock was wrong
		p.Newest = now
	}
	failed := map[string]int{}
	for _, f := range logins.Failed {
		failed[f.IP] = f.Count
	}
	p.Told = slices.DeleteFunc(p.Told, func(at time.Time) bool { return now.Sub(at) < 0 || now.Sub(at) >= day })
	newest, before := p.Newest, p.More
	for _, l := range slices.Backward(logins.Accepted) { // the oldest first
		if !l.At.After(p.Newest) {
			continue
		}
		if l.At.After(newest) {
			newest = l.At
		}
		who := place(l)
		_, known := p.Known[who]
		p.Known[who] = l.At
		told, warned := p.Danger[who]
		danger := failed[l.IP] > failedDanger && (!warned || l.At.Sub(told) >= day)
		var err error
		switch {
		case danger: // also for a known one: his password may be the guessed one
			p.Danger[who] = l.At
			err = b.addLogin(ctx, "bot.login_danger", urgent, l, failed[l.IP])
		case first, known && l.IP != "":
		case len(p.Told) >= loginsMost:
			p.More++
		default:
			p.Told = append(p.Told, now)
			err = b.addLogin(ctx, "bot.login_new", news, l, 0)
		}
		if err != nil {
			return err // the next time all of them come again
		}
	}
	if newest.Equal(p.Newest) && !first && p.More == 0 {
		return nil
	}
	p.Newest = newest
	if first && len(logins.Accepted) > 0 {
		// Somebody can be inside for days already, and only the owner can know.
		text := b.t("bot.login_first", map[string]string{"server": b.Config.ServerName}) + "\n\n" + strings.Join(b.acceptedLines(logins), "\n")
		if err := b.add(ctx, "logins first", news, waiting{About: aboutText, Text: text, Rows: b.ipButtons(ctx, logins, 0)}); err != nil {
			return err
		}
	}
	if p.More > 0 && (now.Sub(p.MoreAt) >= time.Hour || now.Before(p.MoreAt)) {
		if before == 0 {
			p.MoreAt = now.Add(-time.Hour + loginsEvery) // a few minutes, for the rest of them
		} else {
			text := b.t("bot.login_more", map[string]string{"server": b.Config.ServerName, "count": number(p.More)})
			if err := b.add(ctx, "", news, waiting{About: aboutText, Text: text}); err != nil {
				return err
			}
			p.More, p.MoreAt = 0, now
		}
	}
	forgetOld(p, now)
	b.plan.Logins = p
	b.savePlan(ctx)
	return nil
}

// forgetOld keeps the plan small.
func forgetOld(p *loginPlan, now time.Time) {
	names := []string{}
	for name, at := range p.Known {
		if now.Sub(at) > knownAge {
			delete(p.Known, name)
			continue
		}
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return p.Known[b].Compare(p.Known[a]) })
	for _, name := range names[min(len(names), knownMost):] {
		delete(p.Known, name)
	}
	for name, at := range p.Danger {
		if now.Sub(at) >= day {
			delete(p.Danger, name)
		}
	}
}

func (b *Bot) addLogin(ctx context.Context, key string, priority int, l model.Login, failed int) error {
	text := b.t(key, b.loginParams(l, failed))
	if l.Unverified {
		text += "\n\n" + b.t("bot.login_unverified", nil)
	}
	w := waiting{About: aboutText, Text: text, Rows: b.ipButtons(ctx, model.Logins{Accepted: []model.Login{l}}, 0)}
	return b.add(ctx, "login "+l.At.Format(time.RFC3339Nano)+" "+place(l), priority, w)
}

func (b *Bot) loginParams(l model.Login, count int) map[string]string {
	unread := b.t("bot.login_unread", nil)
	return map[string]string{"server": b.Config.ServerName, "user": cmp.Or(l.User, unread), "ip": cmp.Or(l.IP, unread),
		"method": cmp.Or(l.Method, unread), "time": b.clock(l.At), "count": number(count)}
}

// acceptedLines has one line for everybody, the last one first.
func (b *Bot) acceptedLines(logins model.Logins) []string {
	count, order := map[string]int{}, []model.Login{}
	for _, l := range logins.Accepted {
		who := l.User + " " + l.IP
		if count[who]++; count[who] == 1 {
			order = append(order, l)
		}
	}
	lines := []string{}
	for i, l := range order {
		if i == whoMost {
			lines = append(lines, b.t("bot.more", map[string]string{"count": number(len(order) - i)}))
			break
		}
		lines = append(lines, b.t("bot.who_line", b.loginParams(l, count[l.User+" "+l.IP])))
	}
	return lines
}

// newShells tells at once about a shell of somebody outside. Any user can
// pretend one, so each has a limit of his own.
func (b *Bot) newShells(ctx context.Context, shells []model.RemoteShell) error {
	told := maps.Clone(b.plan.Shells)
	if told == nil {
		told = map[string]time.Time{}
	}
	maps.DeleteFunc(told, func(_ string, at time.Time) bool { age := b.Now().Sub(at); return age < 0 || age >= day })
	changed := false
	for _, s := range shells {
		key := s.User + " " + s.IP
		if _, known := told[key]; known {
			continue
		}
		count := 0
		for other := range told {
			if strings.HasPrefix(other, s.User+" ") {
				count++
			}
		}
		if count >= shellsMost {
			continue // /who has them all
		}
		if err := b.add(ctx, "shell "+key, urgent, waiting{About: aboutText, Text: b.shellText("bot.shell_found", s), Rows: b.addressButtons(ctx, []string{s.IP})}); err != nil {
			return err
		}
		told[key], changed = b.Now(), true
	}
	if changed {
		b.plan.Shells = told
		b.savePlan(ctx)
	}
	return nil
}

func (b *Bot) shellText(key string, s model.RemoteShell) string {
	way := b.t("bot.shell_out", map[string]string{"port": number(s.Port)})
	if s.Inbound {
		way = b.t("bot.shell_in", map[string]string{"port": number(s.Port)})
	}
	text := b.t(key, map[string]string{"server": b.Config.ServerName, "user": s.User, "process": s.Process, "pid": number(s.PID),
		"ip": s.IP, "unit": cmp.Or(s.Unit, b.t("bot.login_unread", nil))})
	return strings.Replace(text, "[way]", way, 1)
}

// ipButtons has one button for every address that is shown.
func (b *Bot) ipButtons(ctx context.Context, logins model.Logins, failed int) [][]telegram.Button {
	ips := []string{}
	for _, s := range logins.Shells[:min(shellsMost, len(logins.Shells))] {
		if !slices.Contains(ips, s.IP) {
			ips = append(ips, s.IP)
		}
	}
	for _, l := range logins.Accepted {
		if l.IP != "" && !slices.Contains(ips, l.IP) && len(ips) < whoMost {
			ips = append(ips, l.IP)
		}
	}
	for _, f := range logins.Failed[:min(failed, len(logins.Failed))] {
		if !slices.Contains(ips, f.IP) {
			ips = append(ips, f.IP)
		}
	}
	return b.addressButtons(ctx, ips)
}

func (b *Bot) addressButtons(ctx context.Context, ips []string) [][]telegram.Button {
	rows := [][]telegram.Button{}
	for _, ip := range ips {
		rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.ip_button", map[string]string{"ip": ip}), "ip " + ip}})...)
	}
	return rows
}

// who answers /who.
func (b *Bot) who(ctx context.Context) {
	if !b.Config.Checks.Logins {
		_ = b.send(ctx, b.t("bot.who_off", nil), nil)
		return
	}
	limited, cancel := context.WithTimeout(ctx, portsTime)
	defer cancel()
	logins, warnings, err := b.Server.Logins(limited)
	if err != nil {
		slog.Warn("cannot read the logins", "error", err)
		_ = b.send(ctx, b.collectorError(err), nil)
		return
	}
	lines := []string{}
	for i, s := range logins.Shells {
		if i == shellsMost {
			lines = append(lines, b.t("bot.more", map[string]string{"count": number(len(logins.Shells) - i)}))
			break
		}
		lines = append(lines, b.shellText("bot.who_shell", s))
	}
	if len(lines) > 0 {
		lines = append(lines, "")
	}
	lines = append(append(lines, b.t("bot.who_title", nil)), b.acceptedLines(logins)...)
	if len(logins.Accepted) == 0 && len(warnings) == 0 {
		lines = append(lines, b.t("bot.who_none", nil))
	}
	if len(logins.Failed) > 0 {
		lines = append(lines, "", b.t("bot.who_failed", nil))
	}
	for _, f := range logins.Failed[:min(whoFailed, len(logins.Failed))] {
		lines = append(lines, b.t("bot.who_failed_line", map[string]string{"ip": f.IP, "count": number(f.Count)}))
	}
	for _, warning := range warnings {
		key := map[string]string{collector.WarnLoginsQuiet: "bot.who_quiet", collector.WarnLoginsCut: "bot.who_cut",
			collector.WarnLoginsDropped: "bot.who_cut", collector.WarnShellsUnknown: "bot.who_shells_unknown"}[warning]
		lines = append(lines, "", b.t(cmp.Or(key, "bot.who_unknown"), nil))
	}
	lines = append(lines, "", b.t("bot.who_note", nil))
	_ = b.send(ctx, strings.Join(lines, "\n"), b.ipButtons(ctx, logins, whoFailed))
}

// aboutIP tells what is known about an address. The questions to the internet
// can take long, so nobody waits for them.
func (b *Bot) aboutIP(ctx context.Context, text string) error {
	ip, err := netip.ParseAddr(text)
	if err != nil {
		return err
	}
	started := b.start(ctx, &b.ipBusy, ipTime, func(limited context.Context) func() {
		info, infoErr := b.Server.IPInfo(limited, ip)
		logins, _, loginsErr := b.Server.Logins(limited)
		return func() {
			if infoErr != nil && !errors.Is(infoErr, feeds.ErrNotPublic) {
				slog.Warn("nothing is known about an address", "error", infoErr)
			}
			if loginsErr != nil {
				slog.Warn("cannot read the logins", "error", loginsErr)
			}
			_ = b.send(ctx, b.ipText(ip.String(), info, infoErr, logins, loginsErr), nil)
		}
	})
	if !started {
		return errBusy
	}
	return nil
}

func (b *Bot) ipText(ip string, info feeds.IPInfo, infoErr error, logins model.Logins, loginsErr error) string {
	lines := []string{b.t("bot.ip_title", map[string]string{"ip": ip}), ""}
	network := info.Network
	if info.Range != "" {
		network = strings.TrimSpace(network + " (" + info.Range + ")")
	}
	for _, fact := range []struct{ key, value string }{{"country", flag(info.Country)}, {"city", info.City}, {"provider", info.Provider},
		{"network", network}, {"owner", info.Owner}, {"abuse", info.Abuse}} {
		if fact.value != "" { // the values are written by strangers
			lines = append(lines, codeTags.Replace(b.t("bot.ip_"+fact.key, map[string]string{"value": markLinks(fact.value)})))
		}
	}
	switch {
	case errors.Is(infoErr, feeds.ErrNotPublic):
		lines = append(lines, b.t("bot.ip_inside", nil))
	case infoErr != nil || info == feeds.IPInfo{}:
		lines = append(lines, b.t("bot.ip_failed", nil))
	}
	if loginsErr == nil {
		count, failed := 0, 0
		for _, l := range logins.Accepted {
			if l.IP == ip {
				count++
			}
		}
		for _, f := range logins.Failed {
			if f.IP == ip {
				failed = f.Count
			}
		}
		lines = append(lines, "", b.t("bot.ip_here", map[string]string{"logins": number(count), "failed": number(failed)}))
	}
	if !errors.Is(infoErr, feeds.ErrNotPublic) {
		lines = append(lines, "", b.t("bot.ip_note", nil))
	}
	return strings.Join(lines, "\n")
}

// flag: "NL" -> "🇳🇱 NL".
func flag(country string) string {
	if len(country) != 2 {
		return ""
	}
	return string([]rune{0x1F1E6 + rune(country[0]) - 'A', 0x1F1E6 + rune(country[1]) - 'A'}) + " " + country
}
