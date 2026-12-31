// Updates of system packages that wait. Versions are never compared with the
// releases of the authors: Ubuntu and Debian fix problems in the old version,
// so only apt knows whether something is missing.
package checks

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/servradar/internal/assess"
	"github.com/Yescrypt/servradar/internal/feeds"
	"github.com/Yescrypt/servradar/internal/model"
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
		result := m.judgeUpgrades(ctx, data, system, upgrades)
		if kept > 0 {
			result.Notes = append(result.Notes, assess.Note{Code: "os_kept_back", Params: map[string]string{"count": strconv.Itoa(kept)}})
		}
		m.judgeLists(&result)
		return result, nil
	}}
}

func coversNothing(model.Finding) bool { return false }

func (m machine) judgeUpgrades(ctx context.Context, data SystemFeeds, system *System, upgrades []upgrade) Result {
	security, other := []upgrade{}, []upgrade{}
	for _, u := range upgrades {
		switch {
		case u.old == "": // a new package replaces nothing
		case !slices.ContainsFunc(u.repos, func(r aptRepo) bool { return distroLabel(r.label) }):
			other = append(other, u)
		case slices.ContainsFunc(u.repos, isSecurity):
			security = append(security, u)
		}
	}
	result := Result{}
	if len(security) > 0 {
		f := packagesFinding(SubjectSecurityUpdates, ReasonOSSecurity, security)
		exploited, complete := exploitedCVEs(ctx, data, system, slices.Concat(security, m.kernelUpgrades(system, upgrades)))
		if len(exploited) > 0 {
			f.Severity, f.VulnIDs = model.Red, exploited
			f.Reasons = append([]string{ReasonOSExploited}, f.Reasons...)
		}
		if !complete {
			result.Notes = append(result.Notes, assess.Note{Code: "os_updates_not_rated"})
		}
		result.Findings = append(result.Findings, f)
	}
	if len(other) > 0 {
		result.Findings = append(result.Findings, packagesFinding(SubjectOtherRepository, ReasonOSOtherRepository, other))
	}
	return result
}

func isSecurity(r aptRepo) bool {
	return distroLabel(r.label) &&
		(strings.HasSuffix(r.suite, "-security") || r.label == "Debian-Security" || strings.HasPrefix(r.label, "UbuntuESM"))
}

// packagesFinding: Current is the number of packages, Names are some of them.
func packagesFinding(subject, reason string, upgrades []upgrade) model.Finding {
	names := []string{}
	for _, u := range upgrades {
		names = append(names, model.CleanName(u.name))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	f := finding(KindOS, model.Yellow, subject, reason)
	f.Current, f.Names = strconv.Itoa(len(names)), names[:min(len(names), maxNames)]
	return f
}

// kernelUpgrades: a new kernel is a new package beside the old one, such as
// linux-image-6.8.0-163-generic. What it replaces is the kernel that runs now.
func (m machine) kernelUpgrades(system *System, upgrades []upgrade) []upgrade {
	kernels := []upgrade{}
	release, _ := m.readFile("proc/sys/kernel/osrelease")
	running := "linux-image-" + strings.TrimSpace(string(release))
	for _, u := range upgrades {
		if u.old != "" || !strings.HasPrefix(u.name, "linux-image-") || !slices.ContainsFunc(u.repos, isSecurity) {
			continue
		}
		u.name = running
		for _, p := range system.Installed {
			if p.Name == running {
				u.old = p.Version // else it stays unknown, which is told
			}
		}
		kernels = append(kernels, u)
	}
	return kernels
}

// exploitedCVEs returns the CVEs that the waiting updates fix and that are used
// in attacks. complete is false when that could not be told for every package.
func exploitedCVEs(ctx context.Context, data SystemFeeds, system *System, upgrades []upgrade) (found []string, complete bool) {
	kev, err := data.KEV(ctx)
	if err != nil || kev.CheckedAt.IsZero() {
		return nil, false
	}
	asked, pairs, complete := osvQuestions(system, upgrades)
	// Less than the time of the check: a slow OSV must not lose the finding.
	limited, cancel := context.WithTimeout(ctx, checkTime*8/10)
	defer cancel()
	cves, answered, err := data.SystemCVEs(limited, asked)
	if err != nil {
		return nil, false
	}
	exploited := map[string]bool{}
	for _, pair := range pairs {
		before, after := cves[pair[0]], []string{}
		complete = complete && before != nil
		if pair[1] >= 0 {
			after = cves[pair[1]] // what the new version still has, the update does not fix
		}
		for _, cve := range before {
			if _, known := kev.CVEs[cve]; known && !slices.Contains(after, cve) {
				exploited[cve] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(exploited)), complete && answered
}

// osvQuestions lists what OSV is asked. A pair holds the places of the
// installed and of the new version in that list, -1 when the latter is unknown.
func osvQuestions(system *System, upgrades []upgrade) (asked []model.Package, pairs [][2]int, complete bool) {
	installed := map[[2]string]Installed{}
	for _, p := range system.Installed {
		installed[[2]string{p.Name, p.Version}] = p
	}
	complete = true
	ecosystem := osEcosystem(system)
	for _, u := range upgrades {
		name, _, _ := strings.Cut(u.name, ":") // apt adds the architecture to foreign ones
		p, found := installed[[2]string{name, u.old}]
		if !found {
			complete = false
			continue
		}
		source, version := p.Source, p.SourceVersion
		// The signed kernel is built from the source "linux" or "linux-aws",
		// with the same version. Debian also adds the architecture.
		if rest, signed := strings.CutPrefix(source, "linux-signed"); signed {
			source, version = "linux"+rest, p.Version
			if system.ID == "debian" {
				source = "linux"
			}
		}
		pair := [2]int{len(asked), -1}
		asked = append(asked, model.Package{Ecosystem: ecosystem, Name: source, Version: version})
		// Only then the new source version is known too.
		if version == p.Version {
			pair[1] = len(asked)
			asked = append(asked, model.Package{Ecosystem: ecosystem, Name: source, Version: u.new})
		}
		pairs = append(pairs, pair)
	}
	return asked, pairs, complete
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
	result.Covers = func(f model.Finding) bool {
		if f.Subject == SubjectOldLists {
			return known
		}
		return fresh
	}
}

// listsUpdated tells when "apt update" last worked, from what everybody may
// read. The stamp is exact, but only some systems write it. The folder of the
// lists changes when apt update replaces a file in it. The time of the files
// is the time of the server that made them, and pkgcache.bin is also rewritten
// by every installation, so both are of no use.
func (m machine) listsUpdated() (at time.Time, known bool) {
	lists := filepath.Join(m.root, "var/lib/apt/lists")
	entries, err := os.ReadDir(lists)
	// An emptied folder, as in many images, says nothing however new it is.
	if err != nil || !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.Contains(e.Name(), "_Packages") }) {
		return time.Time{}, false
	}
	for _, path := range []string{lists, filepath.Join(m.root, "var/lib/apt/periodic/update-success-stamp")} {
		if info, err := os.Stat(path); err == nil && info.ModTime().After(at) {
			at = info.ModTime()
		}
	}
	return at, !at.IsZero()
}
