package setup

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
)

const (
	blockerSocket  = "serverqalqon-blocker.socket"
	blockerService = "serverqalqon-blocker.service"
	pinnedFile     = "pinned"
	maxPinnedSize  = 1 << 16
)

// blocking switches the blocking of addresses on or off. It can only be done
// here, at the server, and never in Telegram.
func (r *runner) blocking(ctx context.Context, on bool) error {
	if !isRegular(r.path("token")) {
		return r.stop("setup.not_installed")
	}
	if !on {
		if err := r.stopBlocking(ctx); err != nil {
			return err
		}
		r.print("setup.blocking_off")
		return nil
	}
	if _, err := os.Stat(filepath.Join(r.Root, blocker.NFT)); err != nil {
		return r.stop("setup.blocking_no_nft")
	}
	r.print("setup.blocking_about")
	pinned, err := r.askPinned(ctx)
	if err != nil {
		return err
	}
	// The address at home can change. Then only the console helps.
	r.print("setup.blocking_console")
	answer, err := r.readLine(ctx)
	if err != nil {
		return err
	}
	if answer = strings.ToLower(answer); answer != "ha" && answer != "yes" {
		return r.stop("setup.blocking_no_console")
	}
	if err := r.writeFile(pinnedFile, []byte(strings.Join(pinned, "\n")+"\n"), 0, 0o600); err != nil {
		return err
	}
	// A socket cannot restart while its service runs.
	for _, args := range [][]string{{"stop", blockerService}, {"restart", blockerSocket}, {"start", blockerService}, {"enable", blockerSocket, blockerService}} {
		if err := r.systemctl(ctx, args...); err != nil {
			return errors.Join(err, r.stopBlocking(ctx))
		}
	}
	// It tries its rules before it answers.
	stop := r.wait("setup.wait_rules")
	err = r.CheckBlocking(ctx)
	stop()
	if err != nil {
		r.print("setup.blocking_broken", "error", err.Error())
		return errors.Join(errStop, r.stopBlocking(ctx))
	}
	r.print("setup.blocking_on", "ips", strings.Join(pinned, ", "))
	return nil
}

func (r *runner) stopBlocking(ctx context.Context) error {
	// Ctrl+C must not leave it half on.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return errors.Join(r.systemctl(ctx, "disable", "--now", blockerSocket, blockerService), r.RemoveBlocks(ctx))
}

// askPinned keeps the present addresses on Enter.
func (r *runner) askPinned(ctx context.Context) ([]string, error) {
	present, err := r.readPinned()
	if err != nil {
		return nil, err
	}
	for try := 0; try < maxTries; try++ {
		r.print("setup.blocking_pinned", "default", strings.Join(present, " "))
		answer, err := r.readLine(ctx)
		if err != nil {
			return nil, err
		}
		if answer == "" && len(present) > 0 {
			return present, nil
		}
		if pinned, err := blocker.ParsePinned(answer); err == nil {
			return pinned, nil
		}
		r.print("setup.blocking_pinned_bad")
	}
	return nil, r.stop("setup.too_many")
}

func (r *runner) readPinned() ([]string, error) {
	f, err := openRegular(r.path(pinnedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPinnedSize))
	if err != nil {
		return nil, err
	}
	pinned, err := blocker.ParsePinned(string(data))
	if err != nil {
		return nil, nil // damaged, so it is asked again
	}
	return pinned, nil
}
