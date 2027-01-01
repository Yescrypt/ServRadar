package bot

import (
	"context"
	"html"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	tracesEvery = 2 * time.Minute
	tracesTime  = time.Minute
	tracesShown = 15
	tracesAsked = 50 // questions to dpkg in one look
)

// startTraces tells about a new user, admin, service or cron file. Only root can
// make them, so nobody else can fill the chat with that.
func (b *Bot) startTraces(ctx context.Context) {
	if b.state.step != stepDone || !b.Config.Checks.Logins {
		return
	}
	if wait := b.tracesNext.Sub(b.Now()); wait > 0 && wait <= tracesEvery {
		return
	}
	b.tracesNext = b.Now().Add(tracesEvery)
	known, seen := b.plan.Traces, b.tracesSeen
	b.start(ctx, &b.tracesBusy, tracesTime, func(limited context.Context) func() {
		all, blind, err := b.Server.Traces()
		if err != nil {
			slog.Warn("the users and services are not known", "error", err)
			return func() { b.tracesUnknown(ctx) }
		}
		fresh, waiting := b.freshTraces(limited, all, known, seen)
		return func() {
			if len(blind) > 0 {
				b.tracesUnknown(ctx)
			} else {
				b.tracesFailed = 0
			}
			if b.tracesSeen = waiting; len(fresh) > 0 {
				if err := b.addTraces(ctx, fresh); err != nil {
					slog.Error("save a message", "error", err)
					return
				}
			}
			keys := []string{} // not nil: this was the first look
			for _, trace := range all {
				if !waiting[trace.Key()] {
					keys = append(keys, trace.Key())
				}
			}
			for _, key := range known { // what cannot be read now must not be new later
				if kind, _, _ := strings.Cut(key, " "); slices.Contains(blind, kind) && !slices.Contains(keys, key) {
					keys = append(keys, key)
				}
			}
			if known == nil || !slices.Equal(keys, known) {
				b.plan.Traces = keys
				b.savePlan(ctx)
			}
			b.flush(ctx)
		}
	})
}

// tracesUnknown tells it once a week: silence would look like nothing is new.
func (b *Bot) tracesUnknown(ctx context.Context) {
	const key = "bot.traces_blind"
	if b.tracesFailed++; b.tracesFailed < loginsBlind {
		return
	}
	if age := b.Now().Sub(b.plan.Warned[key]); age >= 0 && age < week {
		return
	}
	if b.notify(ctx, key, b.t(key, nil)+"\n\n🖥 "+html.EscapeString(b.Config.ServerName)) != nil {
		return
	}
	if b.plan.Warned == nil {
		b.plan.Warned = map[string]time.Time{}
	}
	b.plan.Warned[key] = b.Now()
	b.savePlan(ctx)
	b.flush(ctx)
}

// freshTraces leaves out what the first look finds, but for what no healthy
// server has. A new file waits for the second look: while a package is being
// installed, nobody knows yet that the file belongs to it.
func (b *Bot) freshTraces(ctx context.Context, all []checks.Trace, known []string, seen map[string]bool) (fresh []checks.Trace, waiting map[string]bool) {
	waiting = map[string]bool{}
	asked := 0
	for _, trace := range all {
		key := trace.Key()
		never := trace.Kind == checks.TraceRoot || trace.Kind == checks.TracePreload
		if slices.Contains(known, key) || known == nil && !never {
			continue
		}
		if trace.Kind == checks.TraceUnit || trace.Kind == checks.TraceCron {
			if !seen[key] {
				waiting[key] = true
				continue
			}
			// When there is no time left, a file counts as one that no package has:
			// a hundred new files must not hold up the news of a new admin.
			if asked++; asked <= tracesAsked && b.Server.Packaged(ctx, trace.Name) {
				continue
			}
		}
		fresh = append(fresh, trace)
	}
	return fresh, waiting
}

func (b *Bot) addTraces(ctx context.Context, fresh []checks.Trace) error {
	lines, look, priority := []string{}, []string{}, news
	for i, trace := range fresh {
		if !slices.Contains([]string{checks.TraceUser, checks.TraceUnit, checks.TraceCron}, trace.Kind) {
			priority = urgent
		}
		advice := "bot.trace_look_" + trace.Kind
		if trace.Kind == checks.TraceAdmin || trace.Kind == checks.TraceUser {
			advice = "bot.trace_look_root" // the same for every user
		}
		if text := b.t(advice, nil); !slices.Contains(look, text) {
			look = append(look, text)
		}
		if i < tracesShown {
			lines = append(lines, b.t("bot.trace_"+trace.Kind, map[string]string{"name": model.CleanName(trace.Shown())}))
		}
	}
	if left := len(fresh) - tracesShown; left > 0 {
		lines = append(lines, b.t("bot.more", map[string]string{"count": number(left)}))
	}
	text := strings.Join([]string{b.t("bot.traces", map[string]string{"server": b.Config.ServerName}), strings.Join(lines, "\n"),
		b.t("bot.traces_ask", nil) + "\n" + strings.Join(look, "\n")}, "\n\n")
	return b.add(ctx, "", priority, waiting{About: aboutText, Text: text})
}

// admins is the line of /who about those who can do everything.
func (b *Bot) admins() string {
	all, blind, err := b.Server.Traces()
	if err != nil {
		slog.Warn("the users and services are not known", "error", err)
		return b.t("bot.traces_blind", nil)
	}
	names := []string{}
	for _, trace := range all {
		if trace.Kind != checks.TraceAdmin && trace.Kind != checks.TraceRoot {
			continue
		}
		if len(names) == tracesShown {
			names = append(names, "...")
			break
		}
		names = append(names, "<code>"+html.EscapeString(model.CleanName(trace.Shown()))+"</code>")
	}
	shown := strings.Join(names, ", ")
	if len(names) == 0 {
		shown = b.t("bot.admins_root_only", nil)
	}
	line := strings.Replace(b.t("bot.admins", nil), "{names}", shown, 1)
	if len(blind) > 0 {
		line += "\n" + b.t("bot.traces_blind", nil)
	}
	return line + "\n"
}
