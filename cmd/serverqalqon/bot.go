package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/bot"
	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/setup"
	"github.com/Yescrypt/serverqalqon/internal/store"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
	"golang.org/x/term"
)

// bot serves the owner until systemd asks it to stop.
func (t terminal) bot(configPath string, getenv func(string) string, stderr io.Writer) int {
	if os.Geteuid() == 0 {
		t.say(stderr, "cli.bot_as_root", nil)
		return exitError
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.configError(stderr, configPath, err)
		return exitError
	}
	client, err := telegramClient(getenv("CREDENTIALS_DIRECTORY"))
	if err != nil {
		slog.Error("read the token", "error", err)
		t.say(stderr, "cli.no_token", nil)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	saved, err := store.Open(ctx, store.DefaultPath)
	if err != nil {
		slog.Error("open the database", "error", err)
		return exitError
	}
	defer saved.Close()
	b := bot.Bot{Telegram: client, Store: saved, Texts: t.texts, Config: cfg, Claim: bot.DefaultClaim, Owner: bot.DefaultOwner, Now: time.Now, Wait: wait,
		Server: &bot.Local{Version: version, Config: cfg, Socket: collectclient.DefaultSocket, Saved: saved, Data: newFeeds(saved, cfg)}}
	if err := b.Run(ctx); err != nil {
		slog.Error("the bot stopped", "error", err)
		return exitError
	}
	return exitOK
}

// telegramClient takes the token from the file that systemd hands over. It is
// never an argument or an environment variable: other programs can read those.
func telegramClient(folder string) (*telegram.Client, error) {
	if folder == "" {
		return nil, errors.New("CREDENTIALS_DIRECTORY is not set, the bot is started by systemd")
	}
	token, err := os.ReadFile(filepath.Join(folder, "token"))
	if err != nil {
		return nil, err
	}
	return telegram.New(strings.TrimSpace(string(token)), version)
}

func wait(ctx context.Context, pause time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(pause):
		return nil
	}
}

// setup asks its questions at the terminal of root.
func (t terminal) setup(rest []string, stdout, stderr io.Writer, getenv func(string) string) int {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // see withConfig
	options := setup.Options{}
	flags.StringVar(&options.Lang, "lang", "", "")
	flags.BoolVar(&options.NewCode, "new-code", false, "")
	flags.BoolVar(&options.NewToken, "new-token", false, "")
	flags.StringVar(&options.Blocking, "blocking", "", "")
	if err := flags.Parse(rest); err != nil || flags.NArg() > 0 || options.Blocking != "" && options.Blocking != "on" && options.Blocking != "off" ||
		options.Blocking != "" && (options.NewCode || options.NewToken) || options.Lang != "" && options.Lang != "uz" && options.Lang != "en" {
		return t.badUsage(stderr)
	}
	if os.Geteuid() != 0 {
		t.say(stderr, "cli.need_root", nil)
		return exitError
	}
	account, err := user.Lookup(serviceUser)
	if err != nil {
		slog.Error("find the user of the service", "error", err)
		t.say(stderr, "scan.no_user", map[string]string{"user": serviceUser})
		return exitError
	}
	group, err := strconv.Atoi(account.Gid)
	if err != nil {
		slog.Error("find the group of the service", "error", err)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	system := setup.System{Root: "/", In: os.Stdin, Out: stdout, ReadSecret: setup.SecretReader(ctx, os.Stdin, stdout),
		GetMe: botName, ErrToken: telegram.ErrToken, Systemctl: setup.Systemctl, Now: time.Now, GroupID: group,
		CheckBlocking: checkBlocking, RemoveBlocks: func(ctx context.Context) error { return blocker.Remove(ctx, true) }}
	system.Prompt = "SQ> "
	if isTerminal(stdout) && getenv("NO_COLOR") == "" {
		system.Prompt = "\033[1;96mSQ>\033[0m "
		system.Wait = setup.Spinner(stdout)
	}
	setLang := func(lang string) { t.lang = lang }
	// It explains every failure itself.
	if setup.Run(ctx, system, func(key string, params map[string]string) string { return t.text(key, params) }, setLang, options) != nil {
		return exitError
	}
	return exitOK
}

func isTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func botName(ctx context.Context, token string) (string, error) {
	client, err := telegram.New(token, version)
	if err != nil {
		return "", telegram.ErrToken
	}
	me, err := client.Me(ctx)
	return me.Username, err
}
