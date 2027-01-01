package bot

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strconv"
	"time"
)

const (
	goodbyeTime = 5 * time.Second
	longBreak   = 10 * time.Minute
	restartTold = 6 * time.Hour // a bot that fails every minute must not write every minute
)

// guard turns a panic into an error: one broken check must not stop the
// schedule. The value can contain what was read, so it is not logged.
func guard(do func() error) (err error) {
	defer func() {
		if value := recover(); value != nil {
			slog.Error("a check has crashed", "stack", string(debug.Stack()))
			err = fmt.Errorf("panic (%T)", value)
		}
	}()
	return do()
}

// markAlive leaves a trace, so that the next start knows how long nothing ran.
func (b *Bot) markAlive(ctx context.Context) {
	if age := b.Now().Sub(b.state.alive); age >= 0 && age < aliveEvery {
		return
	}
	b.state.alive = b.Now()
	if err := b.Store.SaveSettings(ctx, map[string]string{"alive": strconv.FormatInt(b.state.alive.Unix(), 10)}); err != nil {
		b.saveFailed(ctx, err)
	}
}

// saveFailed tells directly that nothing can be saved, for example because the
// disk is full: then also no finding can be saved, and its alert would be silent.
func (b *Bot) saveFailed(ctx context.Context, failure error) {
	if ctx.Err() != nil {
		return
	}
	slog.Error("the database cannot be used", "error", failure)
	if age := b.Now().Sub(b.toldFull); b.state.owner == 0 || b.state.step != stepDone || age >= 0 && age < 24*time.Hour {
		return
	}
	if _, err := b.sendID(ctx, b.t("bot.cannot_save", map[string]string{"server": b.Config.ServerName}), nil); err == nil {
		b.toldFull = b.Now()
	}
}

// online is called when Telegram answers. What waits is tried at once.
func (b *Bot) online(ctx context.Context) {
	since := b.plan.OfflineSince
	waited, err := b.Store.WaitingMessages(ctx)
	if err == nil {
		err = b.Store.RetryMessages(ctx, b.Now())
	}
	if err != nil {
		slog.Error("the queue of messages", "error", err)
	}
	b.flush(ctx)
	if since.IsZero() {
		return
	}
	left, err := b.Store.WaitingMessages(ctx)
	if err != nil || left > 0 && b.Now().Sub(since) >= offlineLong {
		return // it is told when they are out
	}
	if pause := b.Now().Sub(since); pause >= offlineLong && waited > 0 {
		if err := b.notify(ctx, "offline", b.t("bot.was_offline", map[string]string{"time": b.span(pause)})); err != nil {
			slog.Error("save a message", "error", err)
			return
		}
	}
	b.plan.OfflineSince = time.Time{}
	b.savePlan(ctx)
	b.flush(ctx)
}

// offline remembers since when.
func (b *Bot) offline(ctx context.Context) {
	if since := b.plan.OfflineSince; since.IsZero() || since.After(b.Now()) {
		b.plan.OfflineSince = b.Now()
		b.savePlan(ctx)
	}
}

// greet tells that there was a break.
func (b *Bot) greet(ctx context.Context) {
	if b.state.stoppedMessage != 0 { // the message about the stop is not true any more
		text := b.t("bot.started_again", map[string]string{"server": b.Config.ServerName, "time": b.span(b.Now().Sub(b.state.stoppedAt))})
		if err := b.replace(ctx, b.state.stoppedMessage, text); err != nil {
			slog.Warn("an old message could not be changed", "error", err)
		}
		b.state.stoppedMessage = 0
		if err := b.Store.SaveSettings(ctx, map[string]string{"stopped_message": "0"}); err != nil {
			slog.Error("save the state", "error", err)
		}
		return
	}
	if b.state.owner == 0 || b.state.step != stepDone || b.diedAt.IsZero() {
		return
	}
	pause, told := b.started.Sub(b.diedAt), b.started.Sub(b.plan.RestartTold)
	b.diedAt = time.Time{}
	if pause < longBreak && told >= 0 && told < restartTold {
		return
	}
	if err := b.notify(ctx, "restart", b.t("bot.restarted", map[string]string{"server": b.Config.ServerName, "time": b.span(pause)})); err != nil {
		slog.Error("save a message", "error", err)
		return
	}
	b.plan.RestartTold = b.started
	b.savePlan(ctx)
}

// goodbye is the last message when systemd stops the bot: from now on silence
// does not mean that everything is good.
func (b *Bot) goodbye(stopped context.Context) {
	if stopped.Err() == nil {
		return // a failure, the next start tells about it
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(stopped), goodbyeTime)
	defer cancel()
	b.mu.Lock()
	defer b.mu.Unlock()
	// First: also without the message this was no crash.
	values := map[string]string{"alive": "0", "scan_tries": "0"}
	if err := b.Store.SaveSettings(ctx, values); err != nil {
		slog.Error("save the state", "error", err)
	}
	if b.state.owner == 0 || b.state.step != stepDone {
		return
	}
	id, err := b.sendID(ctx, b.t("bot.stopped", map[string]string{"server": b.Config.ServerName}), nil)
	if err != nil {
		return // it is logged
	}
	values["stopped_message"], values["stopped_at"] = strconv.FormatInt(id, 10), strconv.FormatInt(b.Now().Unix(), 10)
	if err := b.Store.SaveSettings(ctx, values); err != nil {
		slog.Error("save the state", "error", err)
	}
}

// span is a duration for people.
func (b *Bot) span(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return b.t("bot.days", map[string]string{"count": number(int(d / (24 * time.Hour)))})
	case d >= 2*time.Hour:
		return b.t("bot.hours", map[string]string{"count": number(int(d / time.Hour))})
	}
	return b.t("bot.minutes", map[string]string{"count": number(max(1, int(d.Round(time.Minute)/time.Minute)))})
}
