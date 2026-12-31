// Whether the server updates itself, and whether an update still waits for a
// reboot or for a restart of services. Nothing is switched on or restarted.
package checks

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/servradar/internal/assess"
	"github.com/Yescrypt/servradar/internal/model"
)

// Subjects and reason codes of these findings.
const (
	SubjectAutoUpdateOff = "off"
	SubjectNotRunning    = "not_running"
	SubjectReboot        = "reboot"
	SubjectServices      = "services"

	ReasonAutoNotInstalled = "auto_update_not_installed"
	ReasonAutoOff          = "auto_update_off"
	ReasonAutoStale        = "auto_update_stale"
	ReasonReboot           = "reboot_required"
	ReasonRestart          = "restart_needed"
)

const (
	staleDays = 7
	maxUnits  = 50
)

var configLine = regexp.MustCompile(`(?m)^(\S+) "(.*)";$`)

// AutoUpdate checks automatic updates, a waiting reboot and waiting restarts.
func AutoUpdate(services func(ctx context.Context) ([]model.Service, []string, error)) []Check {
	return thisMachine.autoUpdate(services)
}

func (m machine) autoUpdate(services func(ctx context.Context) ([]model.Service, []string, error)) []Check {
	return []Check{
		{Name: "auto_update", Kinds: []string{KindAutoUpdate}, Run: m.automaticUpdates},
		{Name: "reboot", Kinds: []string{KindReboot}, Run: m.reboot},
		{Name: "restart", Kinds: []string{KindRestart}, Run: func(ctx context.Context) (Result, error) {
			running, warnings, err := services(ctx)
			if err != nil {
				return Result{}, err
			}
			return judgeServices(running, warnings), nil
		}},
	}
}

func (m machine) automaticUpdates(ctx context.Context) (Result, error) {
	system, err := m.readSystem(ctx)
	if errors.Is(err, ErrUnsupported) {
		return Result{Covers: coversNothing}, nil // OSUpdates tells it
	}
	if err != nil {
		return Result{}, err
	}
	output, err := m.run(ctx, "/usr/bin/apt-config", "dump")
	if err != nil {
		return Result{}, err
	}
	if !strings.HasSuffix(string(output), ";\n") {
		return Result{}, errors.New("unexpected output of apt-config")
	}
	config := map[string]string{}
	for _, line := range configLine.FindAllStringSubmatch(string(output), -1) {
		config[line[1]] = line[2] // the last one counts
	}
	lists, upgrades := config["APT::Periodic::Update-Package-Lists"], config["APT::Periodic::Unattended-Upgrade"]

	reasons := []string{}
	if !slices.ContainsFunc(system.Installed, func(p Installed) bool { return p.Name == "unattended-upgrades" }) {
		reasons = append(reasons, ReasonAutoNotInstalled)
	}
	if config["APT::Periodic::Enable"] == "0" || isOff(lists) || isOff(upgrades) {
		reasons = append(reasons, ReasonAutoOff)
	}
	if len(reasons) > 0 {
		return Result{Findings: []model.Finding{finding(KindAutoUpdate, model.Yellow, SubjectAutoUpdateOff, reasons...)}}, nil
	}
	// The stamps of /usr/lib/apt/apt.systemd.daily: update-stamp after the
	// lists were loaded, upgrade-stamp after unattended-upgrade succeeded.
	// The third is not written by that script, it counts when it is there.
	days := max(m.overdue(lists, "update-stamp"), m.overdue(upgrades, "upgrade-stamp", "unattended-upgrades-stamp"))
	if days == 0 {
		return Result{}, nil
	}
	f := finding(KindAutoUpdate, model.Yellow, SubjectNotRunning, ReasonAutoStale)
	f.Current = strconv.Itoa(days)
	return Result{Findings: []model.Finding{f}}, nil
}

func isOff(interval string) bool { return interval == "" || interval == "0" }

// overdue returns the days since the newest of the stamps, or 0 when that is
// recent enough. Without a stamp nothing is known: a new server has none.
func (m machine) overdue(interval string, stamps ...string) int {
	var newest time.Time
	for _, stamp := range stamps {
		info, err := os.Stat(filepath.Join(m.root, "var/lib/apt/periodic", stamp))
		if err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	allowed := staleDays
	// Somebody can ask for every 14 days: that is not a broken timer.
	if every, err := strconv.Atoi(strings.TrimSuffix(interval, "d")); err == nil {
		allowed = max(allowed, every+1)
	}
	age := m.now().Sub(newest)
	if newest.IsZero() || age <= time.Duration(allowed)*24*time.Hour {
		return 0
	}
	return int(age / (24 * time.Hour))
}

func (m machine) reboot(context.Context) (Result, error) {
	_, err := os.Stat(filepath.Join(m.root, "run/reboot-required"))
	if errors.Is(err, fs.ErrNotExist) {
		return Result{}, nil
	}
	if err != nil {
		return Result{}, err
	}
	f := finding(KindReboot, model.Yellow, SubjectReboot, ReasonReboot)
	f.Names = m.rebootPackages()
	return Result{Findings: []model.Finding{f}}, nil
}

// rebootPackages only explains the finding, so a bad file gives no names.
func (m machine) rebootPackages() []string {
	const file = "run/reboot-required.pkgs"
	if info, err := os.Lstat(filepath.Join(m.root, file)); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	content, err := m.readFile(file)
	if err != nil {
		return nil
	}
	names := []string{}
	for line := range strings.Lines(string(content)) {
		if name := model.CleanName(strings.TrimSpace(line)); name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	return names[:min(len(names), maxNames)]
}

func judgeServices(running []model.Service, warnings []string) Result {
	result := Result{}
	if len(warnings) > 0 {
		result.Notes = []assess.Note{{Code: "services_incomplete"}}
		result.Covers = coversNothing
	}
	units := []string{}
	for _, s := range running {
		units = append(units, model.CleanName(s.Unit))
	}
	slices.Sort(units)
	units = slices.Compact(units)
	if len(units) > 0 {
		f := finding(KindRestart, model.Yellow, SubjectServices, ReasonRestart)
		f.Names = units[:min(len(units), maxUnits)]
		result.Findings = []model.Finding{f}
	}
	return result
}
