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

	"github.com/Yescrypt/servradar/internal/assess"
	"github.com/Yescrypt/servradar/internal/collectclient"
	"github.com/Yescrypt/servradar/internal/collector"
	"github.com/Yescrypt/servradar/internal/config"
	"github.com/Yescrypt/servradar/internal/feeds"
	"github.com/Yescrypt/servradar/internal/logging"
	"github.com/Yescrypt/servradar/internal/model"
	"github.com/Yescrypt/servradar/internal/store"
)

// serviceUser is the user of the bot. It may talk to the collector.
const serviceUser = "servradar"

// Vulnerability IDs shown for one finding. All of them are in the JSON.
const shownIDs = 3

// scanResult is what "scan --json" prints.
type scanResult struct {
	*assess.Report
	Score     *int              `json:"score"`     // null: nothing was checked
	Ignored   []string          `json:"ignored"`   // fingerprints that the owner ignores, not in the score
	Unchecked []model.Unchecked `json:"unchecked"` // places where projects may be missing
	Warnings  []string          `json:"warnings"`  // of the collector
}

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
	result, err := scanOnce(ctx, cfg, collectclient.DefaultSocket, store.DefaultPath, newFeeds)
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

func newFeeds(saved *store.Store, cfg config.Config) assess.Databases {
	return feeds.New(saved, version, cfg.Projects.PrivateScopes)
}

// scanOnce works on a private copy of the database: the answers saved there
// make it fast, and the owner's choices ("ignore") are known.
func scanOnce(ctx context.Context, cfg config.Config, socket, database string,
	open func(*store.Store, config.Config) assess.Databases) (*scanResult, error) {
	now := time.Now()
	if !cfg.Checks.Packages {
		return &scanResult{Report: &assess.Report{At: now, Findings: []model.Finding{},
			Notes: []assess.Note{{Code: "packages_off"}}},
			Ignored: []string{}, Unchecked: []model.Unchecked{}, Warnings: []string{}}, nil
	}
	server, warnings, err := readServer(ctx, socket)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "servradar-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	saved, err := store.OpenCopy(ctx, database, dir)
	if err != nil {
		return nil, err
	}
	defer saved.Close()

	report, err := assess.Run(ctx, open(saved, cfg), server, now)
	if err != nil {
		return nil, err
	}
	// Saving into the copy applies the same rules as in the bot, for example
	// that an ignored finding comes back when it is attacked.
	if err := assess.Save(ctx, saved, report); err != nil {
		return nil, err
	}
	stored, err := saved.Findings(ctx)
	if err != nil {
		return nil, err
	}
	ignored := map[string]bool{}
	for _, f := range stored {
		ignored[f.Fingerprint] = f.Status == "ignored"
	}
	result := &scanResult{Report: report, Ignored: []string{}, Unchecked: server.Unchecked, Warnings: warnings}
	for _, f := range report.Findings {
		if ignored[f.Fingerprint] {
			result.Ignored = append(result.Ignored, f.Fingerprint)
		}
	}
	score := assess.Score(result.count(model.Red), result.count(model.Yellow))
	result.Score = &score
	return result, nil
}

// readServer asks the collector. Without the projects there is nothing to
// check. Without the ports the check goes on and expects the worst.
func readServer(ctx context.Context, socket string) (assess.Server, []string, error) {
	server := assess.Server{}
	projects, unchecked, warnings, err := collectclient.Projects(ctx, socket)
	if err != nil {
		return server, nil, err
	}
	server.Projects, server.ProjectsRead = projects, true
	server.Unchecked = append([]model.Unchecked{}, unchecked...) // not null in the JSON
	server.NoDocker = slices.Contains(warnings, collector.WarnDockerMissing)

	ports, portWarnings, err := collectclient.Ports(ctx, socket)
	if err != nil {
		slog.Warn("cannot read the ports", "error", err)
	}
	server.Ports, server.NetworkRead = ports, err == nil && len(portWarnings) == 0
	containers, containerWarnings, err := collectclient.Containers(ctx, socket)
	if err != nil {
		slog.Warn("cannot read the containers", "error", err)
	}
	server.Containers = containers
	server.NetworkRead = server.NetworkRead && err == nil && !slices.ContainsFunc(containerWarnings, hidesContainers)
	all := slices.Concat([]string{}, warnings, portWarnings, containerWarnings)
	// Most servers have no Docker, and that is no problem.
	all = slices.DeleteFunc(all, func(warning string) bool { return warning == collector.WarnDockerMissing })
	return server, all, ctx.Err()
}

// hidesContainers is false for the warnings that say that there are none.
func hidesContainers(warning string) bool {
	return warning != collector.WarnDockerMissing && warning != collector.WarnDockerNotRunning
}

func (r *scanResult) isIgnored(f model.Finding) bool {
	return slices.Contains(r.Ignored, f.Fingerprint)
}

// count returns the findings of one severity that the owner does not ignore.
func (r *scanResult) count(severity model.Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity == severity && !r.isIgnored(f) {
			n++
		}
	}
	return n
}

// scanText is the result for a person.
func (t terminal) scanText(r *scanResult) string {
	var out strings.Builder
	out.WriteString("\n")
	for _, f := range r.Findings {
		if !r.isIgnored(f) {
			t.findingText(&out, f)
		}
	}
	if r.Score != nil && len(r.Findings) == len(r.Ignored) {
		t.say(&out, "scan.nothing_found", nil)
		out.WriteString("\n")
	}
	if len(r.Notes)+len(r.Warnings) > 0 {
		t.say(&out, "scan.unknown_title", nil)
		for _, note := range r.Notes {
			t.say(&out, "scan.note_"+note.Code, note.Params)
		}
		if len(r.Warnings) > 0 {
			t.say(&out, "scan.warnings", map[string]string{"count": strconv.Itoa(len(r.Warnings))})
		}
		out.WriteString("\n")
	}
	if r.Score != nil {
		t.say(&out, "scan.summary", map[string]string{
			"score": strconv.Itoa(*r.Score), "projects": strconv.Itoa(r.Projects),
			"red": strconv.Itoa(r.count(model.Red)), "yellow": strconv.Itoa(r.count(model.Yellow)),
			"grey": strconv.Itoa(r.count(model.Grey)), "ignored": strconv.Itoa(len(r.Ignored)),
		})
	}
	return out.String()
}

func (t terminal) findingText(out io.Writer, f model.Finding) {
	place := f.ProjectName
	if f.Path != "" {
		place += ", " + f.Path
	}
	if f.Container != "" {
		place += ", " + t.text("scan.container", map[string]string{"name": f.Container})
	}
	t.say(out, "scan.finding_"+string(f.Severity), map[string]string{"package": f.Subject, "place": place})
	for _, reason := range f.Reasons {
		t.say(out, "scan.reason_"+reason, nil)
	}
	for _, fix := range f.Fixes {
		t.fixText(out, fix)
	}
	ids := strings.Join(f.VulnIDs[:min(shownIDs, len(f.VulnIDs))], ", ")
	if len(f.VulnIDs) > shownIDs {
		ids += ", ..."
	}
	t.say(out, "scan.vulnerabilities", map[string]string{"count": strconv.Itoa(len(f.VulnIDs)), "ids": ids})
	fmt.Fprintln(out)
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
