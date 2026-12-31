package setup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/term"
)

const systemctlTimeout = 90 * time.Second

// Systemctl is the production value of System.Systemctl.
func Systemctl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()
	output, err := systemctlCommand(ctx, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func systemctlCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"LC_ALL=C"}
	return cmd
}

// SecretReader is the production value of System.ReadSecret: typing on the
// terminal without echo. ctx should be cancelled by Ctrl+C.
func SecretReader(ctx context.Context, terminal *os.File) func() (string, error) {
	return func() (string, error) {
		fd := int(terminal.Fd())
		state, err := term.GetState(fd)
		if err != nil {
			return "", fmt.Errorf("not a terminal: %w", err)
		}
		type result struct {
			secret []byte
			err    error
		}
		done := make(chan result, 1)
		go func() {
			secret, err := term.ReadPassword(fd)
			done <- result{secret, err}
		}()
		select {
		case <-ctx.Done():
			// The read is still waiting with the echo off.
			if err := term.Restore(fd, state); err != nil {
				return "", err
			}
			return "", ctx.Err()
		case res := <-done:
			return string(res.secret), res.err
		}
	}
}
