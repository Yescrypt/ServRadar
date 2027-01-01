// Package setup is the logic of "sudo serverqalqon setup": it asks for the bot
// token and the server alias, writes them to /etc/serverqalqon, starts the
// services and shows the one-time code that links the owner. Root runs it.
package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Yescrypt/serverqalqon/internal/config"
)

const (
	maxTries     = 5
	maxAliasLen  = 40
	getMeTimeout = 30 * time.Second

	socketUnit = "serverqalqon-collector.socket"
	botUnit    = "serverqalqon-bot.service"
)

var tokenForm = regexp.MustCompile(`^[0-9]{5,}:[A-Za-z0-9_-]{30,}$`)

// errStop means the problem has already been explained to the user.
var errStop = errors.New("setup stopped")

// Options are the flags of the setup command.
type Options struct {
	Lang              string // "uz" or "en", empty means ask
	NewCode, NewToken bool
	Blocking          string // "on", "off", empty means leave it
}

// System is everything that touches the machine, so tests can replace it.
type System struct {
	Root string // "/" in production, all paths are below it
	In   io.Reader
	Out  io.Writer
	// ReadSecret is hidden typing, see SecretReader. It must return when the
	// user presses Ctrl+C, because only it can set the terminal right again.
	ReadSecret func() (string, error)
	// Prompt stands before every answer.
	Prompt string
	// Wait shows that something is being done, see Spinner. Nil shows nothing.
	Wait      func(text string) (stop func())
	GetMe     func(ctx context.Context, token string) (username string, err error)
	ErrToken  error // GetMe returns it for a token that Telegram does not know
	Systemctl func(ctx context.Context, args ...string) error
	Now       func() time.Time
	GroupID   int // group serverqalqon
	// CheckBlocking asks the blocker whether its rules work here.
	CheckBlocking func(ctx context.Context) error
	// RemoveBlocks opens the server for everybody. The blocker is stopped.
	RemoveBlocks func(ctx context.Context) error
}

type runner struct {
	System
	say     func(key string, params map[string]string) string
	setLang func(string)
	lang    string
}

// Run does the setup. It explains every failure on sys.Out itself, so the
// caller only has to set the exit status.
func Run(ctx context.Context, sys System, say func(key string, params map[string]string) string, setLang func(string), o Options) error {
	r := &runner{System: sys, say: say, setLang: setLang}
	err := r.run(ctx, o)
	switch {
	case err == nil || errors.Is(err, errStop):
	case ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled):
		r.print("setup.stopped")
	default:
		// No error that reaches this line can hold the token, see checkToken.
		r.print("setup.failed", "error", err.Error())
	}
	return err
}

func (r *runner) run(ctx context.Context, o Options) error {
	again := o.NewCode || o.NewToken || o.Blocking != ""
	if err := r.chooseLanguage(ctx, o.Lang, again); err != nil {
		return err
	}
	if err := r.checkSystem(); err != nil {
		return err
	}
	if err := r.checkDir(); err != nil {
		return err
	}
	if o.Blocking != "" {
		return r.blocking(ctx, o.Blocking == "on")
	}
	if again {
		return r.redo(ctx, o)
	}
	return r.install(ctx)
}

// install asks everything before it writes anything. Every step overwrites
// what an interrupted run left, so starting again is always safe.
func (r *runner) install(ctx context.Context) error {
	old, cfg, err := r.readConfig()
	if err != nil {
		return err
	}
	token, username, err := r.askToken(ctx)
	if err != nil {
		return err
	}
	alias, err := r.askAlias(ctx, cfg.ServerName)
	if err != nil {
		return err
	}
	content, err := r.newConfig(old, alias)
	if err != nil {
		return err
	}

	if err := r.makeDir(); err != nil {
		return err
	}
	if err := r.writeToken(token); err != nil {
		return err
	}
	if err := r.writeFile("config.toml", content, r.GroupID, 0o640); err != nil {
		return err
	}
	code, err := r.writeClaim(cfg.OwnerID)
	if err != nil {
		return err
	}
	if err := r.systemctl(ctx, "restart", socketUnit, botUnit); err != nil {
		return err
	}
	r.print("setup.bot", "bot", username)
	r.showCode(code)
	// Last, because install.sh takes an enabled bot for a finished setup.
	return r.systemctl(ctx, "enable", socketUnit, botUnit)
}

// redo handles --new-token and --new-code on an installed server.
func (r *runner) redo(ctx context.Context, o Options) error {
	old, cfg, err := r.readConfig()
	if err != nil {
		return err
	}
	if old == nil || !isRegular(r.path("token")) {
		return r.stop("setup.not_installed")
	}
	if o.NewToken {
		token, username, err := r.askToken(ctx)
		if err != nil {
			return err
		}
		if err := r.writeToken(token); err != nil {
			return err
		}
		if err := r.systemctl(ctx, "restart", botUnit); err != nil {
			return err
		}
		r.print("setup.token_changed", "bot", username)
	}
	if o.NewCode {
		code, err := r.writeClaim(cfg.OwnerID)
		if err != nil {
			return err
		}
		r.showCode(code)
	}
	return nil
}

func (r *runner) chooseLanguage(ctx context.Context, lang string, again bool) error {
	if lang == "" && again {
		// The language chosen at installation is in the old claim.
		if claim, err := ReadClaim(r.path("claim")); err == nil {
			lang = claim.Lang
		}
	}
	for try := 0; lang != "uz" && lang != "en"; try++ {
		if try == maxTries {
			return r.stop("setup.too_many")
		}
		r.print("setup.language")
		answer, err := r.readLine(ctx)
		if err != nil {
			return err
		}
		switch strings.ToLower(answer) {
		case "", "1", "uz":
			lang = "uz"
		case "2", "en":
			lang = "en"
		}
	}
	r.lang = lang
	r.setLang(lang)
	return nil
}

func (r *runner) checkSystem() error {
	release, err := os.ReadFile(filepath.Join(r.Root, "etc/os-release"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var id string
	for _, line := range strings.Split(string(release), "\n") {
		if value, found := strings.CutPrefix(line, "ID="); found {
			id = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	if id != "ubuntu" && id != "debian" {
		return r.stop("setup.bad_os")
	}
	if info, err := os.Stat(filepath.Join(r.Root, "run/systemd/system")); err != nil || !info.IsDir() {
		return r.stop("setup.no_systemd")
	}
	return nil
}

// askToken returns a token that Telegram knows. The token is never printed.
func (r *runner) askToken(ctx context.Context) (token, username string, err error) {
	for try := 0; try < maxTries; try++ {
		r.print("setup.token")
		fmt.Fprint(r.Out, r.Prompt)
		token, err = r.ReadSecret()
		fmt.Fprintln(r.Out) // the hidden Enter was not echoed
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if err != nil {
			return "", "", err // context.Canceled is Ctrl+C
		}
		token = strings.TrimSpace(token)
		if !tokenForm.MatchString(token) {
			r.print("setup.token_form")
			continue
		}
		username, err = r.checkToken(ctx, token)
		if errors.Is(err, r.ErrToken) {
			r.print("setup.token_unknown")
			continue
		}
		if err != nil {
			return "", "", err
		}
		r.print("setup.bot", "bot", username)
		return token, username, nil
	}
	return "", "", r.stop("setup.too_many")
}

// checkToken asks Telegram, again and again while the network fails.
func (r *runner) checkToken(ctx context.Context, token string) (string, error) {
	for {
		limited, cancel := context.WithTimeout(ctx, getMeTimeout)
		stop := r.wait("setup.wait_telegram")
		username, err := r.GetMe(limited, token)
		stop()
		cancel()
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if errors.Is(err, r.ErrToken) {
			return "", r.ErrToken
		}
		if err == nil {
			return clean(username), nil
		}
		// The error is dropped on purpose: an HTTP error holds the URL, and
		// the URL holds the token.
		r.print("setup.network")
		if _, err := r.readLine(ctx); err != nil {
			return "", err
		}
	}
}

func clean(text string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, text)
}

// askAlias keeps the present alias on Enter, even one that was written by hand
// and would not be accepted if typed here.
func (r *runner) askAlias(ctx context.Context, present string) (string, error) {
	for try := 0; try < maxTries; try++ {
		r.print("setup.alias", "default", clean(present))
		answer, err := r.readLine(ctx)
		if err != nil {
			return "", err
		}
		if answer == "" {
			return present, nil
		}
		if validAlias(answer) {
			return answer, nil
		}
		r.print("setup.alias_bad", "max", strconv.Itoa(maxAliasLen))
	}
	return "", r.stop("setup.too_many")
}

func validAlias(alias string) bool {
	if alias == "" || !utf8.ValidString(alias) || utf8.RuneCountInString(alias) > maxAliasLen {
		return false
	}
	for _, c := range alias {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune(" .-_", c) {
			return false
		}
	}
	return true
}

func (r *runner) systemctl(ctx context.Context, args ...string) error {
	defer r.wait("setup.wait_services")()
	if err := r.Systemctl(ctx, args...); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func (r *runner) wait(key string) (stop func()) {
	if r.Wait == nil {
		return func() {}
	}
	return r.Wait(r.say(key, nil))
}

func (r *runner) showCode(code string) {
	if code == "" {
		r.print("setup.owner_set")
		return
	}
	r.print("setup.code", "code", code, "minutes", strconv.Itoa(int(codeLife.Minutes())))
}

// print shows one translated text. pairs are parameter names and values.
func (r *runner) print(key string, pairs ...string) {
	params := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		params[pairs[i]] = pairs[i+1]
	}
	fmt.Fprintln(r.Out, r.say(key, params))
}

func (r *runner) stop(key string, pairs ...string) error {
	r.print(key, pairs...)
	return errStop
}

// configProblems tells what config.Load did not like.
func (r *runner) configProblems(err error) error {
	r.print("setup.bad_config", "path", r.path("config.toml"))
	var configErr *config.Error
	if errors.As(err, &configErr) {
		for _, p := range configErr.Problems {
			fmt.Fprintln(r.Out, r.say(p.Code, p.Params))
		}
	}
	return errStop
}

// readLine reads one byte at a time: a buffered reader could swallow the
// token, which ReadSecret reads from the same terminal.
func (r *runner) readLine(ctx context.Context) (string, error) {
	fmt.Fprint(r.Out, r.Prompt)
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	// A blocked terminal read cannot be cancelled, so it is left behind.
	go func() {
		var line []byte
		b := make([]byte, 1)
		for {
			n, err := r.In.Read(b)
			if n == 1 && b[0] == '\n' {
				done <- result{strings.TrimSpace(string(line)), nil}
				return
			}
			line = append(line, b[:n]...)
			// An unfinished line at the end of input is not an answer.
			if err != nil {
				done <- result{"", err}
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-done:
		return res.line, res.err
	}
}
