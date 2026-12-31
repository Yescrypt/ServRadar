// Package scan runs all checks once and joins their results. The command
// "scan" uses it with a copy of the database, the bot with the real one.
package scan

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/Yescrypt/servradar/internal/assess"
	"github.com/Yescrypt/servradar/internal/checks"
	"github.com/Yescrypt/servradar/internal/collectclient"
	"github.com/Yescrypt/servradar/internal/collector"
	"github.com/Yescrypt/servradar/internal/config"
	"github.com/Yescrypt/servradar/internal/feeds"
	"github.com/Yescrypt/servradar/internal/model"
	"github.com/Yescrypt/servradar/internal/store"
)

const keepFeeds = 30 * 24 * time.Hour

// Databases is what the checks need from internal/feeds.
type Databases interface {
	assess.Databases
	checks.SystemFeeds
	Lifecycles(ctx context.Context) (map[string]feeds.Lifecycle, error)
}

// Input of one scan.
type Input struct {
	Config config.Config
	Socket string // of the collector
	Saved  *store.Store
	Data   Databases
	Now    time.Time
}

// Result is what a scan found. The JSON is the output of "scan --json".
type Result struct {
	At        time.Time         `json:"at"`
	Projects  int               `json:"projects"`
	Findings  []model.Finding   `json:"findings"`  // the most urgent first
	Notes     []assess.Note     `json:"notes"`     // what could not be checked
	Score     *int              `json:"score"`     // null: nothing was checked
	Ignored   []string          `json:"ignored"`   // fingerprints that the owner ignores, not in the score
	Unchecked []model.Unchecked `json:"unchecked"` // places where projects may be missing
	Warnings  []string          `json:"warnings"`  // of the collector

	// CollectorErr is set when the projects could not be read. The rest is checked all the same.
	CollectorErr error `json:"-"`
}

// Run checks everything that is switched on and saves the findings.
func Run(ctx context.Context, in Input) (*Result, error) {
	result := &Result{At: in.Now, Findings: []model.Finding{}, Notes: offNotes(in.Config.Checks),
		Ignored: []string{}, Unchecked: []model.Unchecked{}, Warnings: []string{}}
	if in.Config.Checks == (config.Checks{}) {
		return result, nil
	}
	server, warnings, projectsErr := readServer(ctx, in.Socket)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	result.Projects, result.Unchecked, result.Warnings = len(server.Projects), server.Unchecked, warnings
	result.CollectorErr = projectsErr

	packages := func(model.Finding) bool { return false }
	if in.Config.Checks.Packages {
		report, err := assess.Run(ctx, in.Data, server, in.Now)
		if err != nil {
			return nil, err
		}
		result.add(report.Findings, report.Notes)
		packages = report.Covers
	}
	report, err := checks.Run(ctx, in.serverChecks(server))
	if err != nil {
		return nil, err
	}
	result.add(report.Findings, report.Notes)
	if in.Config.Checks.SecretFiles {
		result.add(nil, nginxContainers(server.Containers))
	}
	slices.SortStableFunc(result.Findings, func(a, b model.Finding) int { return b.Severity.Rank() - a.Severity.Rank() })

	covers := func(f model.Finding) bool { return packages(f) || report.Covers(f) }
	if err := in.Saved.SyncFindings(ctx, in.Now, result.Findings, covers); err != nil {
		return nil, err
	}
	if err := in.Saved.PruneFeeds(ctx, in.Now.Add(-keepFeeds)); err != nil {
		return nil, err
	}
	return result, result.rate(ctx, in.Saved)
}

// serverChecks are the ones that the owner did not switch off.
func (in Input) serverChecks(server assess.Server) []checks.Check {
	on := in.Config.Checks
	all := []checks.Check{}
	if on.SecretFiles {
		all = append(all, checks.SecretFiles())
	}
	if on.Ports {
		all = append(all, checks.Ports(server, func(ctx context.Context, open []store.KnownPort) ([]store.KnownPort, error) {
			return in.Saved.SyncPorts(ctx, in.Now, open)
		}))
	}
	if on.SSH {
		all = append(all, checks.SSH(func(ctx context.Context) (model.SSHConfig, []string, error) {
			return collectclient.SSHConfig(ctx, in.Socket)
		}))
	}
	if on.OS {
		all = append(all, checks.OSUpdates(in.Data))
		all = append(all, checks.AutoUpdate(func(ctx context.Context) ([]model.Service, []string, error) {
			return collectclient.Services(ctx, in.Socket)
		})...)
	}
	if on.EOL {
		all = append(all, checks.EOL(checks.EOLInput{System: checks.ReadSystem, Origins: checks.ReadOrigins,
			Lifecycles: in.Data.Lifecycles, Server: server, ESM: checks.ReadESM, Now: in.Now}))
	}
	return all
}

// nginxContainers: their settings are inside, where the check of secret files
// does not look, and silence would sound like "nothing found".
func nginxContainers(containers []model.Container) []assess.Note {
	notes := []assess.Note{}
	for _, c := range containers {
		if c.State == "running" && c.Versions["NGINX_VERSION"] != "" {
			notes = append(notes, assess.Note{Code: "secret_other_server", Params: map[string]string{"name": "Nginx (" + c.Name + ")"}})
		}
	}
	return notes
}

// offNotes: a check that is switched off must not look like a good result.
func offNotes(on config.Checks) []assess.Note {
	notes := []assess.Note{}
	for _, part := range []struct {
		on   bool
		code string
	}{{on.Packages, "packages_off"}, {on.OS, "os_off"}, {on.EOL, "eol_off"}, {on.Ports, "ports_off"}, {on.SSH, "ssh_off"},
		{on.SecretFiles, "secret_files_off"}} {
		if !part.on {
			notes = append(notes, assess.Note{Code: part.code})
		}
	}
	return notes
}

func (r *Result) add(findings []model.Finding, notes []assess.Note) {
	r.Findings = append(r.Findings, findings...)
	for _, note := range notes {
		// Two checks can miss the same thing, such as the list of ports.
		if len(note.Params) > 0 || !slices.ContainsFunc(r.Notes, func(other assess.Note) bool { return other.Code == note.Code }) {
			r.Notes = append(r.Notes, note)
		}
	}
}

// rate reads back what the owner ignores and counts the rest.
func (r *Result) rate(ctx context.Context, saved *store.Store) error {
	stored, err := saved.Findings(ctx)
	if err != nil {
		return err
	}
	ignored := map[string]bool{}
	for _, f := range stored {
		ignored[f.Fingerprint] = f.Status == "ignored"
	}
	for _, f := range r.Findings {
		if ignored[f.Fingerprint] {
			r.Ignored = append(r.Ignored, f.Fingerprint)
		}
	}
	score := assess.Score(r.Count(model.Red), r.Count(model.Yellow))
	r.Score = &score
	return nil
}

// IsIgnored tells whether the owner does not want to hear about it.
func (r *Result) IsIgnored(f model.Finding) bool { return slices.Contains(r.Ignored, f.Fingerprint) }

// Count returns the findings of one severity that the owner does not ignore.
func (r *Result) Count(severity model.Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity == severity && !r.IsIgnored(f) {
			n++
		}
	}
	return n
}

// readServer asks the collector. The error is that of the projects. Without
// the ports the checks go on and expect the worst.
func readServer(ctx context.Context, socket string) (assess.Server, []string, error) {
	projects, unchecked, warnings, projectsErr := collectclient.Projects(ctx, socket)
	if projectsErr != nil {
		slog.Warn("cannot read the projects", "error", projectsErr)
	}
	server := assess.Server{Projects: projects, ProjectsRead: projectsErr == nil,
		Unchecked: append([]model.Unchecked{}, unchecked...)} // not null in the JSON

	ports, portWarnings, portsErr := collectclient.Ports(ctx, socket)
	if portsErr != nil {
		slog.Warn("cannot read the ports", "error", portsErr)
	}
	containers, containerWarnings, containersErr := collectclient.Containers(ctx, socket)
	if containersErr != nil {
		slog.Warn("cannot read the containers", "error", containersErr)
	}
	server.Ports, server.Containers = ports, containers
	server.NetworkRead = portsErr == nil && len(portWarnings) == 0 &&
		containersErr == nil && !slices.ContainsFunc(containerWarnings, hidesContainers)
	// From both answers: Docker can be restarted between them.
	server.NoDocker = slices.ContainsFunc(slices.Concat(warnings, containerWarnings), func(w string) bool { return !hidesContainers(w) })

	all := slices.Concat([]string{}, warnings, portWarnings, containerWarnings)
	// Most servers have no Docker, and that is no problem.
	all = slices.DeleteFunc(all, func(w string) bool { return w == collector.WarnDockerMissing })
	return server, all, projectsErr
}

// hidesContainers is false for the warnings that say that there are none.
func hidesContainers(warning string) bool {
	return warning != collector.WarnDockerMissing && warning != collector.WarnDockerNotRunning
}
