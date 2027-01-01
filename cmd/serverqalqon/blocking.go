package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/setup"
)

const blockerTimeout = 30 * time.Second

// blocker serves until systemd asks it to stop.
func (t terminal) blocker(rest []string, getenv func(string) string, stderr io.Writer) int {
	if len(rest) > 0 {
		return t.badUsage(stderr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := blocker.Run(ctx, serviceUser, getenv("STATE_DIRECTORY"), getenv("CREDENTIALS_DIRECTORY")); err != nil {
		slog.Error("the blocker stopped", "error", err)
		return exitError
	}
	return exitOK
}

// blocking is for an owner who has locked somebody out by mistake and cannot use
// Telegram.
func (t terminal) blocking(rest []string, stdout, stderr io.Writer) int {
	if len(rest) != 1 || rest[0] != "clear" {
		return t.badUsage(stderr)
	}
	if os.Geteuid() != 0 {
		t.say(stderr, "cli.need_root_clear", nil)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt, syscall.SIGHUP)
	defer stop()
	if err := clearBlocks(ctx); err != nil {
		slog.Error("the blocks could not be removed", "error", err)
		t.say(stderr, "cli.clear_failed", nil)
		return exitError
	}
	t.say(stdout, "cli.cleared", nil)
	return exitOK
}

// clearBlocks does not ask the blocker: it must also help when that is broken,
// or kept busy by a bot that was broken into.
func clearBlocks(ctx context.Context) error {
	// A lost SSH session or Ctrl+C must not leave the blocker stopped half way.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	units := []string{"serverqalqon-blocker.socket", "serverqalqon-blocker.service"}
	isOn := setup.Systemctl(ctx, "is-enabled", "--quiet", units[0]) == nil
	// A blocker that still runs would write its blocks back.
	err := setup.Systemctl(ctx, append([]string{"stop"}, units...)...)
	err = errors.Join(err, blocker.Remove(ctx, false))
	if isOn {
		err = errors.Join(err, setup.Systemctl(ctx, append([]string{"start"}, units...)...))
	}
	return err
}

func checkBlocking(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, blockerTimeout)
	defer cancel()
	_, err := blocker.Ask(ctx, blocker.DefaultSocket, blocker.Request{Op: blocker.OpList})
	return err
}
