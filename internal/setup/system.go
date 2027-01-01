package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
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
// terminal that shows a star for every character. ctx should be cancelled by a
// signal; Ctrl+C itself arrives here as a character.
func SecretReader(ctx context.Context, terminal *os.File, stars io.Writer) func() (string, error) {
	return func() (string, error) {
		fd := int(terminal.Fd())
		state, err := term.MakeRaw(fd)
		if err != nil {
			return "", fmt.Errorf("not a terminal: %w", err)
		}
		type result struct {
			secret string
			err    error
		}
		done := make(chan result, 1)
		go func() {
			secret, err := readStars(terminal, stars) // "</dev/tty" cannot be written to
			done <- result{secret, err}
		}()
		var res result
		select {
		case <-ctx.Done(): // the read is still waiting
			res.err = ctx.Err()
		case res = <-done:
		}
		return res.secret, errors.Join(res.err, term.Restore(fd, state))
	}
}

const maxSecret = 200

// readStars reads one line from a raw terminal. It reads single bytes, so that
// nothing of the next answer is swallowed.
func readStars(in io.Reader, out io.Writer) (string, error) {
	var secret []byte
	b := make([]byte, 1)
	escape := false
	for {
		n, err := in.Read(b)
		if n == 0 {
			if err == nil {
				continue
			}
			return "", err
		}
		c := b[0]
		switch {
		case escape: // an arrow key or the like: up to its last letter
			escape = c == '[' || c == 'O' || c < '@' || c > '~'
		case c == 27:
			escape = true
		case c == '\r' || c == '\n':
			return string(secret), nil
		case c == 3: // Ctrl+C
			return "", context.Canceled
		case c == 4 && len(secret) == 0: // Ctrl+D
			return "", io.EOF
		case c == 127 || c == 8: // backspace
			if len(secret) > 0 {
				secret = secret[:len(secret)-1]
				fmt.Fprint(out, "\b \b")
			}
		case c == 21: // Ctrl+U
			fmt.Fprint(out, strings.Repeat("\b \b", len(secret)))
			secret = nil
		case c > ' ' && c < 127 && len(secret) < maxSecret:
			secret = append(secret, c)
			fmt.Fprint(out, "*")
		}
	}
}

// Spinner is the production value of System.Wait: it shows that something is
// being done until the returned function is called.
func Spinner(out io.Writer) func(text string) (stop func()) {
	return func(text string) func() {
		stopped, ended := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(ended)
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for i := 0; ; i++ {
				fmt.Fprintf(out, "\r\033[1;96m%c\033[0m %s", []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[i%10], text)
				select {
				case <-stopped:
					fmt.Fprint(out, "\r\033[K")
					return
				case <-ticker.C:
				}
			}
		}()
		return func() { close(stopped); <-ended }
	}
}
