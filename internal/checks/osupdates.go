// Updates of system packages that wait. Versions are never compared with the
// releases of the authors: Ubuntu and Debian fix problems in the old version,
// so only apt knows whether something is missing.
package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Subjects and reason codes of the findings about system packages.
const (
	SubjectSecurityUpdates = "security_updates"
	SubjectOtherRepository = "other_repository"
	SubjectOldLists        = "old_lists"

	ReasonOSSecurity        = "os_security_updates"
	ReasonOSOtherRepository = "os_other_repository"
	ReasonOSOldLists        = "os_old_lists"
	ReasonOSExploited       = "kev"
)

const (
	listsMaxAge = 3 * 24 * time.Hour
	maxNames    = 20
)

// SystemFeeds is what the updates are compared with, from internal/feeds.
type SystemFeeds interface {
	KEV(ctx context.Context) (feeds.KEV, error)
	SystemCVEs(ctx context.Context, packages []model.Package) (cves [][]string, complete bool, err error)
}

// OSUpdates looks at the updates that apt would install. It installs nothing
// and does not call "apt update".
func OSUpdates(data SystemFeeds) Check { return thisMachine.osUpdates(data) }

func (m machine) osUpdates(data SystemFeeds) Check {
	return Check{Name: "os_updates", Kinds: []string{KindOS}, Run: func(ctx context.Context) (Result, error) {
		system, err := m.readSystem(ctx)
		if errors.Is(err, ErrUnsupported) {
			return Result{Notes: []assess.Note{{Code: "os_unsupported"}}, Covers: coversNothing}, nil
		}
		if err != nil {
			return Result{}, err
		}
		output, err := m.run(ctx, "/usr/bin/apt-get", "-s", "dist-upgrade")
		if err != nil {
			return Result{}, err
		}
		upgrades, kept, err := parseSimulation(string(output))
		if err != nil {
			return Result{}, err
		}
		result := m.judgeUpgrades(ctx, data, system, upgrades, kept)
		if len(kept) > 0 {
			result.Notes = append(result.Notes, assess.Note{Code: "os_kept_back", Params: map[string]string{"count": strconv.Itoa(len(kept))}})
		}
		m.judgeLists(&result)
		return result, nil
	}}
}

func coversNothing(model.Finding) bool { return false }

// judgeUpgrades: apt names only the newest repository of an update. A security
// fix that a later ordinary update contains looks ordinary, so for those OSV is
// asked whether they fix something. Packages that are held back are not in the
// list of updates, but stay as dangerous as before.
func (m machine) judgeUpgrades(ctx context.Context, data SystemFeeds, system *System, upgrades []upgrade, kept []string) Result {
	security, other := []string{}, []string{}
	doubtful, changes := []string{}, []change{} // of the same length
	for _, u := range upgrades {
		distro := slices.ContainsFunc(u.repos, func(r aptRepo) bool { return distroLabel(r.label) })
		if u.old == "" {
			if strings.HasPrefix(u.name, "linux-image-") && distro {
				// A new kernel is a new package beside the old one, such as
				// linux-image-6.8.0-163-generic. It replaces the one that runs.
				doubtful, changes = append(doubtful, u.name), append(changes, m.kernelChange(system, u.new))
			}
			continue // any other new package replaces nothing
		}
		if !distro {
			other = append(other, u.name)
			continue
		}
		if slices.ContainsFunc(u.repos, isSecurity) {
			security = append(security, u.name)
		}
		doubtful, changes = append(doubtful, u.name), append(changes, system.change(u.name, u.new))
	}
	for _, name := range kept {
		doubtful, changes = append(doubtful, name), append(changes, system.change(name, ""))
	}

	rated, notes, complete := rateChanges(ctx, data, system, changes)
	// OSV answers with an empty list, not an error, for a release that it does
	// not have. A waiting security update always closes something.
	if complete && len(security) > 0 && !slices.ContainsFunc(rated, func(r rating) bool { return r.vulnerable }) {
		complete = false
		notes = append(notes, assess.Note{Code: "os_updates_not_rated"})
	}
	exploited := []string{}
	for i, r := range rated {
		if r.fixes || len(r.exploited) > 0 {
			security = append(security, doubtful[i])
		}
		exploited = append(exploited, r.exploited...)
	}
	result := Result{Notes: notes, Covers: func(f model.Finding) bool { return complete || f.Subject != SubjectSecurityUpdates }}
	if len(security) > 0 {
		f := packagesFinding(SubjectSecurityUpdates, ReasonOSSecurity, security)
		markExploited(&f, exploited, complete)
		result.Findings = append(result.Findings, f)
	}
	if len(other) > 0 {
		result.Findings = append(result.Findings, packagesFinding(SubjectOtherRepository, ReasonOSOtherRepository, other))
	}
	return result
}

// markExploited makes a finding red when it is about CVEs used in attacks.
func markExploited(f *model.Finding, cves []string, complete bool) {
	if len(cves) > 0 {
		cves = slices.Clone(cves)
		slices.Sort(cves)
		f.Severity, f.VulnIDs = model.Red, slices.Compact(cves)
		f.Reasons = append([]string{ReasonOSExploited}, f.Reasons...)
	}
	f.Unsure = !complete
}

func isSecurity(r aptRepo) bool {
	return distroLabel(r.label) &&
		(strings.HasSuffix(r.suite, "-security") || r.label == "Debian-Security" || strings.HasPrefix(r.label, "UbuntuESM"))
}

// packagesFinding: Current is the number of packages, Names are some of them.
func packagesFinding(subject, reason string, packages []string) model.Finding {
	names := []string{}
	for _, name := range packages {
		names = append(names, model.CleanName(name))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	f := finding(KindOS, model.Yellow, subject, reason)
	f.Current, f.Names = strconv.Itoa(len(names)), names[:min(len(names), maxNames)]
	return f
}

// change is one source package that gets another version.
type change struct {
	source, before string // empty when the installed package is not known
	after          string // empty when it is not known
}

// change of an installed binary package.
func (s *System) change(name, newVersion string) change {
	name, _, _ = strings.Cut(name, ":") // apt adds the architecture to foreign ones
	i := slices.IndexFunc(s.Installed, func(p Installed) bool { return p.Name == name })
	if i < 0 {
		return change{}
	}
	p := s.Installed[i]
	// The signed kernel is built from the source "linux" or "linux-aws", with
	// the same version. Debian also adds the architecture.
	if rest, signed := strings.CutPrefix(p.Source, "linux-signed"); signed {
		if s.ID == "debian" {
			rest = ""
		}
		return change{"linux" + rest, p.Version, newVersion}
	}
	// Only then the new source version is known too.
	if p.SourceVersion != p.Version {
		newVersion = ""
	}
	return change{p.Source, p.SourceVersion, newVersion}
}

// rating of one change.
type rating struct {
	vulnerable bool     // the installed version has known problems
	fixes      bool     // the new version has fewer of them
	exploited  []string // CVEs that are used in attacks and that it fixes
}

// rateChanges compares the changes with OSV and KEV. complete is false when
// something could not be told, and a note then says so.
func rateChanges(ctx context.Context, data SystemFeeds, system *System, changes []change) (rated []rating, notes []assess.Note, complete bool) {
	rated = make([]rating, len(changes))
	if len(changes) == 0 {
		return rated, nil, true
	}
	incomplete := []assess.Note{{Code: "os_updates_not_rated"}}
	kev, err := data.KEV(ctx)
	complete = err == nil && !kev.CheckedAt.IsZero()
	if age := time.Since(kev.CheckedAt); complete && age > listsMaxAge {
		notes = append(notes, assess.Note{Code: "kev_old", Params: map[string]string{"days": strconv.Itoa(int(age / (24 * time.Hour)))}})
	}
	// Two questions for every change. OSV skips the ones without a version.
	asked := []model.Package{}
	for _, c := range changes {
		for _, version := range []string{c.before, c.after} {
			asked = append(asked, model.Package{Ecosystem: osEcosystem(system), Name: c.source, Version: version})
		}
	}
	// Less than the time of the check: a slow OSV must not lose the finding.
	limited, cancel := context.WithTimeout(ctx, checkTime*8/10)
	defer cancel()
	cves, answered, err := data.SystemCVEs(limited, asked)
	if err != nil {
		return rated, append(notes, incomplete...), false
	}
	complete = complete && answered
	for i := range changes {
		before, after := cves[2*i], cves[2*i+1]
		complete = complete && before != nil && (after != nil || changes[i].after == "")
		rated[i].vulnerable = len(before) > 0
		// What the new version still has, the update does not fix.
		left := map[string]bool{}
		for _, cve := range after {
			left[cve] = true
		}
		for _, cve := range before {
			if left[cve] {
				continue
			}
			rated[i].fixes = rated[i].fixes || after != nil
			if _, attacked := kev.CVEs[cve]; attacked {
				rated[i].exploited = append(rated[i].exploited, cve)
			}
		}
	}
	if !complete {
		notes = append(notes, incomplete...)
	}
	return rated, notes, complete
}

// osEcosystem is the name that OSV uses: "Ubuntu:24.04:LTS", "Ubuntu:25.10", "Debian:13".
func osEcosystem(system *System) string {
	major, minor, _ := strings.Cut(system.Version, ".")
	if system.ID == "debian" {
		return "Debian:" + major
	}
	year, _ := strconv.Atoi(major)
	if minor == "04" && year%2 == 0 {
		return "Ubuntu:" + system.Version + ":LTS"
	}
	return "Ubuntu:" + system.Version
}

// judgeLists: with old lists "no update waits" means nothing.
func (m machine) judgeLists(result *Result) {
	at, known := m.listsUpdated()
	age := m.now().Sub(at)
	fresh := known && age <= listsMaxAge
	if !known {
		result.Notes = append(result.Notes, assess.Note{Code: "os_lists_unknown"})
	} else if !fresh {
		f := finding(KindOS, model.Yellow, SubjectOldLists, ReasonOSOldLists)
		f.Current = strconv.Itoa(int(age / (24 * time.Hour)))
		result.Findings = append(result.Findings, f)
	}
	rated := result.Covers
	result.Covers = func(f model.Finding) bool {
		if f.Subject == SubjectOldLists {
			return known
		}
		return fresh && rated(f)
	}
}

// listsUpdated tells when "apt update" last worked, from what everybody may
// read. The stamp is exact, but only some systems write it. Where it is missing,
// the folder of the lists must do: it changes when apt update replaces a file
// in it, which a partly failed update does too. The time of the files
// is the time of the server that made them, and pkgcache.bin is also rewritten
// by every installation, so both are of no use.
func (m machine) listsUpdated() (at time.Time, known bool) {
	lists := filepath.Join(m.root, "var/lib/apt/lists")
	entries, err := os.ReadDir(lists)
	// An emptied folder, as in many images, says nothing however new it is.
	if err != nil || !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.Contains(e.Name(), "_Packages") }) {
		return time.Time{}, false
	}
	for _, path := range []string{filepath.Join(m.root, "var/lib/apt/periodic/update-success-stamp"), lists} {
		if info, err := os.Stat(path); err == nil {
			return info.ModTime(), true
		}
	}
	return time.Time{}, false
}
