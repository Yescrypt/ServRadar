package bot

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// summary joins what the parts of the last checks say beside the findings.
type summary struct {
	At       time.Time // of the oldest part: nothing is older than that
	Projects int
	Notes    []assess.Note
	Warnings int
	Late     bool // some part did not run in time
}

// summary returns false when nothing was checked yet.
func (b *Bot) summary() (summary, bool) {
	s, any := summary{Notes: scan.OffNotes(b.Config.Checks)}, b.Config.Checks.NothingOn()
	for _, p := range b.active() {
		if p.name == partAttacks {
			continue
		}
		state := b.plan.Parts[p.name]
		if age := b.Now().Sub(state.Done); state.Done.IsZero() || age > 2*p.every+time.Hour || age < -time.Minute { // the clock was wrong
			s.Late = true
		}
		if state.Done.IsZero() {
			continue
		}
		any = true
		if s.At.IsZero() || state.Done.Before(s.At) {
			s.At = state.Done
		}
		// Every part asks the same collector, so adding would count twice.
		s.Projects, s.Warnings = max(s.Projects, state.Projects), max(s.Warnings, state.Warnings)
		s.Notes = append(s.Notes, state.Notes...)
	}
	return s, any
}

// writeDaily reminds of urgent findings and tells the other new ones together.
func (b *Bot) writeDaily(ctx context.Context) (*letter, error) {
	reds, yellows, err := b.daily(ctx)
	if err != nil || len(reds)+len(yellows) == 0 {
		return nil, err
	}
	parts := []string{b.t("bot.daily_title", map[string]string{"server": b.Config.ServerName, "icon": icon(slices.Concat(reds, yellows))})}
	shown := slices.Clone(reds[:shownOf(reds)])
	if len(reds) > 0 {
		parts = append(parts, b.t("bot.daily_reds", map[string]string{"count": number(len(reds))}), b.jobs(reds, 0))
	}
	if len(yellows) > 0 {
		parts = append(parts, b.t("bot.daily_new", map[string]string{"count": number(len(yellows))}), b.jobs(yellows, len(shown)))
		shown = append(shown, yellows[:shownOf(yellows)]...)
	}
	return &letter{strings.Join(parts, "\n\n"), b.listButtons(ctx, shown, 0, len(shown)), func(int64) error {
		if len(reds) == 0 {
			b.plan.Quiet = append(b.plan.Quiet, b.Now())
			b.savePlan(ctx)
		}
		return b.told(ctx, slices.Concat(shown, yellows)...)
	}}, nil
}

// writeWeekly is sent also when there is nothing to do: silence could mean that
// this program is dead.
func (b *Bot) writeWeekly(ctx context.Context) (*letter, error) {
	list, err := b.open(ctx)
	if err != nil {
		return nil, err
	}
	since := b.plan.ScoreAt
	if since.IsZero() {
		since = b.Now().Add(-week)
	}
	solved, err := b.Store.SolvedSince(ctx, since)
	if err != nil {
		return nil, err
	}
	jobs := slices.DeleteFunc(slices.Clone(list), func(f store.StoredFinding) bool { return f.Severity == model.Grey })
	shown := jobs[:min(len(jobs), weeklyMost)]
	score := assess.Score(len(only(list, model.Red)), len(only(list, model.Yellow)))
	last, _ := b.summary()
	unknown := b.unknown(last)
	params := map[string]string{"server": b.Config.ServerName, "score": number(score), "bar": bar(score), "time": b.clock(last.At), "icon": icon(jobs)}
	parts := []string{}
	switch {
	case b.Config.Checks.NothingOn():
		parts = append(parts, b.t("bot.report_unrated", params))
	case len(jobs) > 0:
		title := b.t("bot.weekly_title", params)
		if b.plan.Score != nil {
			title += " " + b.t("bot.weekly_before", map[string]string{"score": number(*b.plan.Score)})
		}
		lines := []string{b.t("bot.weekly_jobs", map[string]string{"count": number(len(shown))})}
		for i, f := range shown {
			lines = append(lines, icons[f.Severity]+" "+number(i+1)+". "+b.job(f.Finding))
		}
		if more := len(jobs) - len(shown); more > 0 {
			lines = append(lines, b.t("bot.weekly_more", map[string]string{"count": number(more)}))
		}
		parts = append(parts, title, strings.Join(lines, "\n"))
	case unknown != "" || last.At.IsZero(): // not checked is not good
		parts = append(parts, b.t("bot.weekly_unsure", params))
	default:
		parts = append(parts, b.t("bot.weekly_good", params))
	}
	if unknown != "" {
		parts = append(parts, unknown)
	}
	if attacks := b.weeklyAttacks(); attacks != "" && b.Config.Checks.Logins {
		parts = append(parts, attacks)
	}
	if solved > 0 {
		parts = append(parts, b.t("bot.weekly_solved", map[string]string{"count": number(solved)}))
	}
	if b.plan.NewVersion != "" {
		parts = append(parts, b.t("bot.new_version", map[string]string{"version": b.plan.NewVersion}))
	}
	return &letter{strings.Join(parts, "\n\n"), b.listButtons(ctx, shown, 0, len(shown)), func(int64) error {
		b.plan.Score, b.plan.ScoreAt = &score, b.Now()
		b.savePlan(ctx)
		return b.told(ctx, slices.Concat(shown, only(jobs, model.Yellow))...)
	}}, nil
}

// job says in one line what to do, where the title says what is wrong.
func (b *Bot) job(f model.Finding) string {
	params := b.params(f)
	params["count"] = number(len(f.VulnIDs))
	closesAll := !slices.ContainsFunc(f.Fixes, func(fix model.Fix) bool { return fix.Target == "" || slices.Contains(fix.Notes, "partly_fixed") })
	switch {
	case slices.Contains(f.Reasons, assess.ReasonMalicious):
	case f.Kind == model.KindPackage && closesAll && len(f.VulnIDs) > 0:
		return b.t("bot.job_package", params)
	case f.Kind == checks.KindEOL && slices.Contains(f.Reasons, checks.ReasonEOLSoon):
		return b.t("bot.job_eol_soon", params)
	}
	return b.title(f)
}

// writeMonthly is the only message that tells about what is not urgent.
func (b *Bot) writeMonthly(ctx context.Context) (*letter, error) {
	all, err := b.Store.Findings(ctx)
	if err != nil {
		return nil, err
	}
	hidden, greys, ends := 0, []store.StoredFinding{}, []string{}
	for _, f := range all {
		if f.Status == "ignored" {
			hidden++
			continue
		}
		if f.Severity == model.Grey {
			greys = append(greys, f)
		}
		if f.Kind == checks.KindEOL && f.EndsAt.After(b.Now()) && len(ends) < pageSize {
			ends = append(ends, "• "+b.t("bot.job_eol_soon", b.params(f.Finding)))
		}
	}
	parts := []string{b.t("bot.monthly_title", map[string]string{"server": b.Config.ServerName})}
	shown := greys[:shownOf(greys)]
	if len(greys) > 0 {
		parts = append(parts, b.t("bot.monthly_grey", map[string]string{"count": number(len(greys))})+"\n"+b.jobs(greys, 0))
	} else {
		parts = append(parts, b.t("bot.monthly_no_grey", nil))
	}
	if len(ends) > 0 {
		parts = append(parts, b.t("bot.monthly_ends", nil)+"\n"+strings.Join(ends, "\n"))
	}
	if hidden > 0 {
		parts = append(parts, b.t("bot.monthly_hidden", map[string]string{"count": number(hidden)}))
	}
	return &letter{strings.Join(parts, "\n\n"), b.listButtons(ctx, shown, 0, len(shown)), func(int64) error { return b.told(ctx, greys...) }}, nil
}
