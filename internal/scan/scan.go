// Package scan runs all checks once and joins their results. The command
// "scan" uses it with a copy of the database, the bot with the real one.
package scan

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

const keepFeeds = 30 * 24 * time.Hour

// Databases is what the checks need from internal/feeds.
type Databases interface {
	assess.Databases
	checks.SystemFeeds
	Lifecycles(ctx context.Context) (map[string]feeds.Lifecycle, error)
	OwnReleases(ctx context.Context) ([]feeds.OwnRelease, error)
}

// Input of one scan.
type Input struct {
	Config config.Config
	Socket string // of the collector
	// Blocker is the socket of the blocker, which knows what the owner has closed.
	Blocker string
	Saved   *store.Store
	Data    Databases
	Now     time.Time
	// Version of this program, to look for a newer one.
	Version string
	// Known is what the collector told earlier. With it the projects are not read
	// again, which is enough to judge them with new data from the internet.
	Known *Known
}

var blockerTime = 15 * time.Second // the tests make it shorter

const portGone = 12 * time.Minute // longer than two checks of the ports

// Known is the answer of the collector.
type Known struct {
	server      assess.Server
	warnings    []string
	projectsErr error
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
	// NewVersion is a newer ServerQalqon, or "".
	NewVersion string `json:"-"`
	// Known is for a later Input.
	Known *Known `json:"-"`
}

// Run checks everything that is switched on and saves the findings.
func Run(ctx context.Context, in Input) (*Result, error) {
	seen, err := look(ctx, in, "")
	if err != nil {
		return nil, err
	}
	if in.Config.Checks == (config.Checks{}) {
		return seen.result, nil
	}
	covers := seen.covers
	if in.Config.Checks == (config.Checks{Ports: true}) {
		if covers, err = patient(ctx, in, covers); err != nil {
			return nil, err
		}
	}
	if err := in.Saved.SyncFindings(ctx, in.Now, seen.result.Findings, covers); err != nil {
		return nil, err
	}
	if in.Config.Checks.Packages { // the ports are checked too often for this
		if err := in.Saved.PruneFeeds(ctx, in.Now.Add(-keepFeeds)); err != nil {
			return nil, err
		}
	}
	if in.Config.Checks.NothingOn() {
		return seen.result, nil
	}
	return seen.result, seen.result.rate(ctx, in.Saved)
}

// patient is for the check of the ports that runs every few minutes. A port is
// solved when it was missing for a while: a database that restarts just then
// would come back as a new urgent finding, although the owner had ignored it, and
// a user could raise an alarm every few minutes. A full scan does not wait.
func patient(ctx context.Context, in Input, covers func(model.Finding) bool) (func(model.Finding) bool, error) {
	saved, err := in.Saved.Findings(ctx)
	if err != nil {
		return nil, err
	}
	recent := map[string]bool{}
	for _, f := range saved {
		if age := in.Now.Sub(f.LastSeen); age >= 0 && age < portGone {
			recent[f.Fingerprint] = true
		}
	}
	return func(f model.Finding) bool { return !recent[f.Fingerprint] && covers(f) }, nil
}

// RunPart is Run for some of the checks. Its notes are only about those.
func RunPart(ctx context.Context, in Input, part config.Checks) (*Result, error) {
	in.Config.Checks = in.Config.Checks.And(part)
	result, err := Run(ctx, in)
	if err == nil {
		result.Notes = withoutOff(result.Notes)
	}
	return result, err
}

// sight is what one look at the server gives, before anything is saved.
type sight struct {
	result *Result
	server assess.Server
	covers func(model.Finding) bool
}

// look runs the checks. With a project ID all other projects are left out.
func look(ctx context.Context, in Input, projectID string) (*sight, error) {
	result := &Result{At: in.Now, Findings: []model.Finding{}, Notes: OffNotes(in.Config.Checks),
		Ignored: []string{}, Unchecked: []model.Unchecked{}, Warnings: []string{}}
	seen := &sight{result: result, covers: func(model.Finding) bool { return false }}
	if in.Config.Checks == (config.Checks{}) {
		return seen, nil
	}
	known := in.Known
	if in.Config.Checks == (config.Checks{Disks: true}) {
		known = &Known{} // every hour, and the collector knows nothing about them
	}
	if known == nil {
		// Reading the projects is work for the disk, the ports do not need it.
		known = readServer(ctx, in.Socket, in.Blocker, in.Config.Checks.Packages || in.Config.Checks.EOL)
	}
	server, warnings, projectsErr := known.server, known.warnings, known.projectsErr
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if projectID != "" {
		server.Projects = slices.DeleteFunc(slices.Clone(server.Projects), func(p model.Project) bool { return p.ID != projectID })
	}
	seen.server = server
	result.Projects, result.Unchecked, result.Warnings = len(server.Projects), server.Unchecked, warnings
	result.CollectorErr, result.Known = projectsErr, known

	packages := func(model.Finding) bool { return false }
	if in.Config.Checks.Packages {
		report, err := assess.Run(ctx, in.Data, server, in.Now)
		if err != nil {
			return nil, err
		}
		result.add(report.Findings, report.Notes)
		packages = report.Covers
	}
	report, err := checks.Run(ctx, in.serverChecks(server, result))
	if err != nil {
		return nil, err
	}
	result.add(report.Findings, report.Notes)
	seen.covers = func(f model.Finding) bool { return packages(f) && !runsOldCode(server, f) || report.Covers(f) }
	return seen, nil
}

// runsOldCode: the new package is on the disk, but the program was started
// before that, so the old one still works in memory.
func runsOldCode(server assess.Server, f model.Finding) bool {
	return slices.ContainsFunc(server.Projects, func(p model.Project) bool {
		return p.ID == f.ProjectID && p.Running == "yes" && !p.StartedAt.IsZero() && p.StartedAt.Before(p.ManifestAt)
	})
}

// serverChecks are the ones that the owner did not switch off.
func (in Input) serverChecks(server assess.Server, result *Result) []checks.Check {
	on := in.Config.Checks
	all := []checks.Check{}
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
		all = append(all, checks.AutoUpdate(in.Data, func(ctx context.Context) ([]model.Service, []string, error) {
			return collectclient.Services(ctx, in.Socket)
		})...)
	}
	if on.EOL {
		all = append(all, checks.EOL(checks.EOLInput{System: checks.ReadSystem, Origins: checks.ReadOrigins,
			Lifecycles: in.Data.Lifecycles, Server: server, ESM: checks.ReadESM, Now: in.Now}))
	}
	if on.Disks {
		all = append(all, checks.Disks())
	}
	if on.Certificates {
		all = append(all, checks.Certificates(server))
	}
	if on.NewVersion {
		all = append(all, checks.NewVersion(in.Version, in.Data.OwnReleases, &result.NewVersion))
	}
	if on.SecretFiles {
		all = append(all, checks.SecretFiles(server)) // the slowest one is the last
	}
	return all
}

// OffNotes: a check that is switched off must not look like a good result.
func OffNotes(on config.Checks) []assess.Note {
	notes := []assess.Note{}
	for _, part := range []struct {
		on   bool
		code string
	}{{on.Packages, "packages_off"}, {on.OS, "os_off"}, {on.EOL, "eol_off"}, {on.Ports, "ports_off"}, {on.SSH, "ssh_off"},
		{on.SecretFiles, "secret_files_off"}, {on.Logins, "logins_off"},
		{on.Certificates, "certificates_off"}, {on.Disks, "disks_off"}} {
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
		if !slices.ContainsFunc(r.Notes, func(other assess.Note) bool { return other.Code == note.Code && maps.Equal(other.Params, note.Params) }) {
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
		for i := range r.Findings {
			// The store keeps a higher severity when a source did not answer.
			if r.Findings[i].Unsure && r.Findings[i].Fingerprint == f.Fingerprint {
				r.Findings[i] = f.Finding
			}
		}
	}
	slices.SortStableFunc(r.Findings, func(a, b model.Finding) int { return b.Severity.Rank() - a.Severity.Rank() })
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

// readServer asks the collector. Without the ports the checks go on and expect
// the worst.
func readServer(ctx context.Context, socket, blockerSocket string, withProjects bool) *Known {
	var projects []model.Project
	var unchecked []model.Unchecked
	var warnings []string
	var projectsErr error
	if withProjects {
		projects, unchecked, warnings, projectsErr = collectclient.Projects(ctx, socket)
	}
	if projectsErr != nil {
		slog.Warn("cannot read the projects", "error", projectsErr)
	}
	server := assess.Server{Projects: projects, ProjectsRead: withProjects && projectsErr == nil,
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
	// It sets its rules again before it answers, so this is true now.
	// Its socket takes questions also when it is broken, so the wait has an end.
	limited, cancel := context.WithTimeout(ctx, blockerTime)
	defer cancel()
	lists, blockerErr := blocker.Ask(limited, blockerSocket, blocker.Request{Op: blocker.OpList})
	if blockerErr != nil && !errors.Is(blockerErr, blocker.ErrOff) {
		slog.Warn("cannot read which ports are closed", "error", blockerErr)
	}
	server.ClosedPorts = lists.Ports
	server.NetworkRead = portsErr == nil && len(portWarnings) == 0 &&
		containersErr == nil && !slices.ContainsFunc(containerWarnings, hidesContainers)
	// From both answers: Docker can be restarted between them.
	server.NoDocker = slices.ContainsFunc(slices.Concat(warnings, containerWarnings), func(w string) bool { return !hidesContainers(w) })

	all := slices.Concat([]string{}, warnings, portWarnings, containerWarnings)
	// Most servers have no Docker, and that is no problem.
	all = slices.DeleteFunc(all, func(w string) bool { return w == collector.WarnDockerMissing })
	return &Known{server, all, projectsErr}
}

// hidesContainers is false for the warnings that say that there are none.
func hidesContainers(warning string) bool {
	return warning != collector.WarnDockerMissing && warning != collector.WarnDockerNotRunning
}
