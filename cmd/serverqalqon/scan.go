package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/logging"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// serviceUser is the user of the bot. It may talk to the collector.
const serviceUser = "serverqalqon"

// How many are shown for one finding. All of them are in the JSON.
const (
	shownIDs   = 3
	shownNames = 8
)

// scan runs one check without Telegram and without changing the database.
func (t terminal) scan(configPath string, asJSON bool, stdout, stderr io.Writer) int {
	// The result goes to stdout, and with --json nothing else may be there.
	slog.SetDefault(logging.New(stderr))
	if os.Geteuid() == 0 {
		return t.scanAsServiceUser(configPath, asJSON, stdout, stderr)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.configError(stderr, configPath, err)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	t.say(stderr, "scan.started", nil)
	result, err := scanOnce(ctx, cfg, collectclient.DefaultSocket, store.DefaultPath,
		func(saved *store.Store, cfg config.Config) scan.Databases { return newFeeds(saved, cfg) })
	switch {
	case ctx.Err() != nil:
		t.say(stderr, "scan.stopped", nil)
		return exitError
	case errors.Is(err, collectclient.ErrNotReachable):
		t.say(stderr, "scan.no_collector", nil)
		return exitError
	case errors.Is(err, collectclient.ErrBusy):
		t.say(stderr, "scan.collector_busy", nil)
		return exitError
	case err != nil:
		slog.Error("scan failed", "error", err)
		t.say(stderr, "scan.failed", nil)
		return exitError
	}
	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(result)
	} else {
		_, err = io.WriteString(stdout, t.scanText(result))
	}
	if err != nil {
		slog.Error("write the result", "error", err)
		return exitError
	}
	return exitOK
}

// scanAsServiceUser starts this program again without root rights: answers from
// the internet are never read as root.
func (t terminal) scanAsServiceUser(configPath string, asJSON bool, stdout, stderr io.Writer) int {
	credential, err := credentialOf(serviceUser)
	if err != nil {
		slog.Error("find the user of the service", "error", err)
		t.say(stderr, "scan.no_user", map[string]string{"user": serviceUser})
		return exitError
	}
	absolute, err := filepath.Abs(configPath) // the child starts in another folder
	if err != nil {
		slog.Error("find the settings file", "error", err)
		return exitError
	}
	args := []string{"scan", "--config", absolute}
	if asJSON {
		args = append(args, "--json")
	}
	child := exec.Command("/proc/self/exe", args...)
	child.Dir = "/"
	child.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=" + t.lang}
	// Pipes and an own session keep the terminal of root out of its reach: a
	// program that has it could type commands there. The bot has the same user and
	// can write into the pipes, so the output is cleaned here once more.
	out, outErr := child.StdoutPipe()
	problems, problemsErr := child.StderrPipe()
	if err := errors.Join(outErr, problemsErr); err != nil {
		slog.Error("start the scan", "error", err)
		return exitError
	}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: credential, Setsid: true}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt, syscall.SIGHUP)
	defer signal.Stop(stop)
	if err := child.Start(); err != nil {
		slog.Error("start the scan", "error", err)
		t.say(stderr, "scan.failed", nil)
		return exitError
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				_ = child.Process.Signal(syscall.SIGTERM) // it cleans up and ends by itself
			case <-done:
				return
			}
		}
	}()
	var copies sync.WaitGroup
	var outputErr error
	copies.Go(func() { outputErr = copyPrintable(stdout, out) })
	copies.Go(func() { _ = copyPrintable(stderr, problems) })
	copies.Wait() // Wait closes the pipes
	err = child.Wait()
	close(done)
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || !exit.Exited() { // otherwise it has told why
			slog.Error("scan failed", "error", err)
			t.say(stderr, "scan.failed", nil)
		}
		return exitError
	}
	if outputErr != nil {
		slog.Error("write the result", "error", outputErr)
		return exitError
	}
	return exitOK
}

// copyPrintable leaves out everything that could control a terminal. It reads
// to the end even when writing fails, so that the other program does not hang.
func copyPrintable(to io.Writer, from io.Reader) (failed error) {
	reader := bufio.NewReader(from)
	line := []byte{}
	for {
		r, _, err := reader.ReadRune()
		if err == nil && (r == '\n' || unicode.IsPrint(r)) {
			line = utf8.AppendRune(line, r)
		}
		if err != nil || r == '\n' || len(line) > 4096 {
			_, writeErr := to.Write(line)
			failed = cmp.Or(failed, writeErr)
			line = line[:0]
		}
		if err != nil {
			return failed
		}
	}
}

// credentialOf has no extra groups, so the ones of root are dropped too.
func credentialOf(name string) (*syscall.Credential, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if err := errors.Join(uidErr, gidErr); err != nil {
		return nil, err
	}
	if uid == 0 || gid == 0 {
		return nil, fmt.Errorf("user %s has root rights", name)
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

func newFeeds(saved *store.Store, cfg config.Config) *feeds.Feeds {
	return feeds.New(saved, version, cfg.Projects.PrivateScopes)
}

// scanOnce works on a private copy of the database: the answers saved there
// make it fast, and the owner's choices ("ignore") are known.
func scanOnce(ctx context.Context, cfg config.Config, socket, database string,
	open func(*store.Store, config.Config) scan.Databases) (*scan.Result, error) {
	dir, err := os.MkdirTemp("", "serverqalqon-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	saved, err := store.OpenCopy(ctx, database, dir)
	if err != nil {
		return nil, err
	}
	defer saved.Close()
	result, err := scan.Run(ctx, scan.Input{Config: cfg, Socket: socket, Blocker: blocker.DefaultSocket, Saved: saved, Data: open(saved, cfg), Version: version, Now: time.Now()})
	if err != nil {
		return nil, err
	}
	// Somebody waits at the terminal and can start the collector.
	if result.CollectorErr != nil {
		return nil, result.CollectorErr
	}
	return result, nil
}

// scanText is the result for a person.
func (t terminal) scanText(r *scan.Result) string {
	var out strings.Builder
	out.WriteString("\n")
	for _, f := range r.Findings {
		if !r.IsIgnored(f) {
			t.findingText(&out, f)
		}
	}
	if r.Score != nil && len(r.Findings) == len(r.Ignored) {
		t.say(&out, "scan.nothing_found", nil)
		out.WriteString("\n")
	}
	if len(r.Notes)+len(r.Warnings) > 0 {
		t.say(&out, "scan.unknown_title", nil)
		said := ""
		for _, note := range r.Notes {
			// Notes that differ only in a detail of the JSON have the same text.
			line := t.text("scan.note_"+note.Code, note.Params) + "\n"
			if !strings.Contains(said, line) {
				said += line
			}
		}
		out.WriteString(said)
		if len(r.Warnings) > 0 {
			t.say(&out, "scan.warnings", map[string]string{"count": strconv.Itoa(len(r.Warnings))})
		}
		out.WriteString("\n")
	}
	if r.Score != nil {
		gaps := ""
		if len(r.Notes)+len(r.Warnings) > 0 {
			gaps = t.text("scan.gaps", nil)
		}
		t.say(&out, "scan.summary", map[string]string{
			"score": strconv.Itoa(*r.Score), "gaps": gaps, "projects": strconv.Itoa(r.Projects),
			"red": strconv.Itoa(r.Count(model.Red)), "yellow": strconv.Itoa(r.Count(model.Yellow)),
			"grey": strconv.Itoa(r.Count(model.Grey)), "ignored": strconv.Itoa(len(r.Ignored)),
		})
	}
	return out.String()
}

func (t terminal) findingText(out io.Writer, f model.Finding) {
	places := []string{f.ProjectName, f.Path}
	if f.Container != "" {
		places = append(places, t.text("scan.container", map[string]string{"name": f.Container}))
	}
	places = slices.DeleteFunc(places, func(place string) bool { return place == "" })
	date := t.text("scan.date_unknown", nil)
	if !f.EndsAt.IsZero() {
		date = f.EndsAt.Format("2006-01-02") // a day, not a moment: no time zone
	}
	params := map[string]string{"subject": f.Subject, "current": f.Current, "target": f.Target,
		"port": strconv.Itoa(f.Port), "date": date, "names": shorten(f.Names, shownNames)}

	title := t.text(titleKey(f), params)
	if len(places) > 0 {
		title += " (" + strings.Join(places, ", ") + ")"
	}
	t.say(out, "scan.finding_"+string(f.Severity), map[string]string{"title": title})
	for _, reason := range f.Reasons {
		t.say(out, "scan.reason_"+reason, params)
	}
	if len(f.Names) > 0 {
		t.say(out, "scan.names", params)
	}
	for _, fix := range f.Fixes {
		t.fixText(out, fix)
	}
	switch f.Kind {
	case checks.KindEOL:
		if f.Target != "" {
			t.say(out, "scan.advice_eol", params)
		}
	case checks.KindPort, checks.KindSecretFile:
		t.say(out, "scan.advice_"+f.Kind, params)
	case checks.KindDisk, checks.KindCertificate:
		t.say(out, "scan.advice_"+f.Reasons[0], params)
	case checks.KindSSH:
		t.say(out, "scan.advice_ssh_"+f.Subject, params)
	}
	if len(f.VulnIDs) > 0 {
		t.say(out, "scan.vulnerabilities", map[string]string{"count": strconv.Itoa(len(f.VulnIDs)), "ids": shorten(f.VulnIDs, shownIDs)})
	}
	fmt.Fprintln(out)
}

// titleKey: some kinds have a code as the subject, others a name.
func titleKey(f model.Finding) string {
	switch f.Kind {
	case checks.KindOS, checks.KindAutoUpdate, checks.KindReboot, checks.KindRestart, checks.KindSSH, checks.KindServerQalqon:
		return "scan.title_" + f.Kind + "_" + f.Subject
	}
	return "scan.title_" + f.Kind
}

func shorten(list []string, most int) string {
	if len(list) > most {
		return strings.Join(list[:most], ", ") + ", ..."
	}
	return strings.Join(list, ", ")
}

func (t terminal) fixText(out io.Writer, fix model.Fix) {
	if fix.Target == "" {
		t.say(out, "scan.fix_none", map[string]string{"current": fix.Current})
	} else {
		risk := t.text("scan.risk_"+fix.BreakRisk, nil)
		t.say(out, "scan.fix", map[string]string{"current": fix.Current, "target": fix.Target, "risk": risk})
	}
	for _, note := range fix.Notes {
		t.say(out, "scan.fix_"+note, map[string]string{"date": fix.WaitUntil.Local().Format("2006-01-02")})
	}
}
