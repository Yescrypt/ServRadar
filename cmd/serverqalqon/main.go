// Command serverqalqon finds outdated and exposed things on a server and tells
// the owner about them. This file only reads the command line and hands the
// work to the internal packages.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"unicode"

	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/i18n"
	"github.com/Yescrypt/serverqalqon/internal/logging"
)

// Set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2 // the command line itself is wrong
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

// terminal writes translated texts in one language.
type terminal struct {
	texts *i18n.Translator
	lang  string
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	slog.SetDefault(logging.New(stdout))
	// A token pasted into the wrong setting would be shown in the error,
	// and systemd keeps stderr in the journal.
	stderr = logging.HideTokens(stderr)
	texts, err := i18n.Load()
	if err != nil {
		slog.Error("load translations", "error", err)
		return exitError
	}
	term := terminal{texts: texts, lang: language(getenv)}

	if len(args) == 0 {
		term.say(stderr, "cli.usage", nil)
		return exitUsage
	}
	command, rest := args[0], args[1:]
	switch command {
	case "help", "-h", "--help":
		return term.help(rest, stdout, stderr)
	case "version":
		return term.version(rest, stdout, stderr)
	case "setup":
		return term.setup(rest, stdout, stderr, getenv)
	case "blocking":
		return term.blocking(rest, stdout, stderr)
	case "blocker":
		return term.blocker(rest, getenv, stderr)
	case "bot", "collector", "scan":
		return term.withConfig(command, rest, stdout, stderr, getenv)
	}
	term.say(stderr, "cli.unknown_command", map[string]string{"command": command})
	term.say(stderr, "cli.usage", nil)
	return exitUsage
}

func (t terminal) help(rest []string, stdout, stderr io.Writer) int {
	if len(rest) > 0 {
		return t.badUsage(stderr)
	}
	t.say(stdout, "cli.usage", nil)
	return exitOK
}

func (t terminal) version(rest []string, stdout, stderr io.Writer) int {
	if len(rest) > 0 {
		return t.badUsage(stderr)
	}
	fmt.Fprintf(stdout, "serverqalqon %s %s\n", version, commit(debug.ReadBuildInfo()))
	return exitOK
}

// withConfig runs the commands that need the settings file.
func (t terminal) withConfig(command string, rest []string, stdout, stderr io.Writer, getenv func(string) string) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	// The flag package would print the raw argument, control characters included.
	flags.SetOutput(io.Discard)
	path := flags.String("config", config.DefaultPath, "")
	asJSON := false
	if command == "scan" {
		flags.BoolVar(&asJSON, "json", false, "")
	}
	if err := flags.Parse(rest); err != nil || flags.NArg() > 0 {
		return t.badUsage(stderr)
	}

	switch command {
	case "scan":
		return t.scan(*path, asJSON, stdout, stderr)
	case "collector":
		// It reads the file itself at every request. An error in it must not stop
		// it: systemd would give up on the socket after a few failed starts.
		return runCollector(*path)
	}
	return t.bot(*path, getenv, stderr)
}

// runCollector serves until systemd asks it to stop.
func runCollector(configPath string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := collector.Run(ctx, configPath); err != nil {
		slog.Error("collector stopped", "error", err)
		return exitError
	}
	return exitOK
}

func (t terminal) configError(stderr io.Writer, path string, err error) {
	t.say(stderr, "cli.config_error", map[string]string{"path": path})
	var bad *config.Error
	if !errors.As(err, &bad) {
		slog.Error("load config", "error", err)
		return
	}
	for _, problem := range bad.Problems {
		t.say(stderr, problem.Code, problem.Params)
	}
}

func (t terminal) badUsage(stderr io.Writer) int {
	t.say(stderr, "cli.usage", nil)
	return exitUsage
}

// say prints one text.
func (t terminal) say(w io.Writer, key string, params map[string]string) {
	fmt.Fprintln(w, t.text(key, params))
}

// text returns one text. Parameters come from the command line, the settings
// file and the projects, so they are cleaned before they can reach the terminal.
func (t terminal) text(key string, params map[string]string) string {
	clean := map[string]string{}
	for name, value := range params {
		clean[name] = printable(value)
	}
	// i18n escapes parameters for Telegram's HTML; a terminal needs them as they are.
	return strings.TrimRight(html.UnescapeString(t.texts.T(t.lang, key, clean)), "\n")
}

// printable drops control and invisible characters, which could move the
// cursor, recolor the screen or reorder the text.
func printable(value string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, value)
}

// language follows the usual locale variables: the first one set wins.
func language(getenv func(string) string) string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if value := getenv(name); value != "" {
			if strings.HasPrefix(value, "uz") {
				return "uz"
			}
			break
		}
	}
	return "en"
}

// commit returns the git revision the program was built from.
func commit(info *debug.BuildInfo, ok bool) string {
	if !ok {
		return "unknown"
	}
	revision, dirty := "", ""
	for _, setting := range info.Settings {
		switch {
		case setting.Key == "vcs.revision":
			revision = setting.Value
		case setting.Key == "vcs.modified" && setting.Value == "true":
			dirty = "-dirty"
		}
	}
	if revision == "" {
		return "unknown"
	}
	return revision + dirty
}
