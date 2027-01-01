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
	_, err := askBlocker(context.Background(), blocker.OpClear)
	switch {
	case errors.Is(err, blocker.ErrOff):
		t.say(stdout, "cli.blocking_is_off", nil)
		return exitOK
	case err != nil:
		slog.Error("the blocks could not be removed", "error", err)
		t.say(stderr, "cli.clear_failed", nil)
		return exitError
	}
	t.say(stdout, "cli.cleared", nil)
	return exitOK
}

func askBlocker(ctx context.Context, op string) (blocker.Lists, error) {
	ctx, cancel := context.WithTimeout(ctx, blockerTimeout)
	defer cancel()
	return blocker.Ask(ctx, blocker.DefaultSocket, blocker.Request{Op: op})
}

func checkBlocking(ctx context.Context) error {
	_, err := askBlocker(ctx, blocker.OpList)
	return err
}
