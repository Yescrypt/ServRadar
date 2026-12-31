package checks

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Yescrypt/servradar/internal/feeds"
	"github.com/Yescrypt/servradar/internal/model"
)

// fakeOSV knows CVEs by "source@version".
type fakeOSV struct {
	cves map[string]string
	kev  []string
	err  error
}

func (f fakeOSV) KEV(context.Context) (feeds.KEV, error) {
	list := map[string]feeds.Exploited{}
	for _, cve := range f.kev {
		list[cve] = feeds.Exploited{}
	}
	return feeds.KEV{CVEs: list, CheckedAt: time.Now()}, nil
}

func (f fakeOSV) SystemCVEs(_ context.Context, packages []model.Package) ([][]string, bool, error) {
	cves := [][]string{}
	for _, p := range packages {
		found := []string{}
		if cve := f.cves[p.Ecosystem+" "+p.Name+"@"+p.Version]; cve != "" {
			found = append(found, cve)
		}
		cves = append(cves, found)
	}
	return cves, true, f.err
}

// checkOS runs the check on a sample whose lists have the age.
func checkOS(t *testing.T, system, simulation string, data fakeOSV, age time.Duration) *Report {
	t.Helper()
	m := fakeMachine(t, sample(t, system, "os-release"), map[string]string{
		"dpkg-query": sample(t, system, "dpkg-query.txt"), "apt-get": simulation,
	})
	writeFile(t, m.root, "var/lib/apt/lists/x_Packages", "", 0)
	writeFile(t, m.root, "proc/sys/kernel/osrelease", "6.8.0-155-generic\n", 0) // of the server of the sample
	// The folder was just made, so only a later clock can make it old.
	m.now = func() time.Time { return time.Now().Add(age) }
	writeFile(t, m.root, "var/lib/apt/periodic/update-success-stamp", "", 0)
	report, err := Run(context.Background(), []Check{m.osUpdates(data)})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func noteCodes(report *Report) []string {
	codes := []string{}
	for _, n := range report.Notes {
		codes = append(codes, n.Code)
	}
	return codes
}

func TestOSUpdates(t *testing.T) {
	for _, test := range []struct{ system, security, other string }{
		{"ubuntu-22.04", "50", "1"}, {"ubuntu-24.04", "55", ""}, {"debian-13", "19", "1"},
	} {
		report := checkOS(t, test.system, sample(t, test.system, "apt-get-s.txt"), fakeOSV{}, 0)
		got := map[string]string{}
		for _, f := range report.Findings {
			got[f.Subject] = f.Current
			if f.Severity != model.Yellow || len(f.Names) > 20 || !slices.IsSorted(f.Names) {
				t.Errorf("%s: %+v", test.system, f)
			}
		}
		if got[SubjectSecurityUpdates] != test.security || got[SubjectOtherRepository] != test.other || len(report.Notes) != 0 {
			t.Errorf("%s: %v %v", test.system, got, report.Notes)
		}
	}
}

func TestExploited(t *testing.T) {
	const old = "Ubuntu:22.04:LTS openssl@3.0.2-0ubuntu1.18"
	const new = "Ubuntu:22.04:LTS openssl@3.0.2-0ubuntu1.31"
	simulation := sample(t, "ubuntu-22.04", "apt-get-s.txt")
	for _, test := range []struct {
		name  string
		data  fakeOSV
		red   bool
		notes []string
	}{
		{"in KEV", fakeOSV{cves: map[string]string{old: "CVE-2024-1"}, kev: []string{"CVE-2024-1"}}, true, []string{}},
		{"not in KEV", fakeOSV{cves: map[string]string{old: "CVE-2024-1"}}, false, []string{}},
		{"not fixed by the update", fakeOSV{cves: map[string]string{old: "CVE-2024-1", new: "CVE-2024-1"}, kev: []string{"CVE-2024-1"}}, false, []string{}},
		{"OSV fails", fakeOSV{err: errors.New("down")}, false, []string{"os_updates_not_rated"}},
	} {
		report := checkOS(t, "ubuntu-22.04", simulation, test.data, 0)
		f := report.Findings
		i := slices.IndexFunc(f, func(f model.Finding) bool { return f.Subject == SubjectSecurityUpdates })
		red := f[i].Severity == model.Red
		if red != test.red || red != (f[i].Reasons[0] == "kev") || red != (len(f[i].VulnIDs) == 1) || !slices.Equal(noteCodes(report), test.notes) {
			t.Errorf("%s: %+v %v", test.name, f[i], report.Notes)
		}
	}
}

// Nginx 1.24 looks old, but Ubuntu fixes it in place: no waiting update, no finding.
func TestOldNginxWithoutUpdate(t *testing.T) {
	report := checkOS(t, "ubuntu-24.04", "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", fakeOSV{}, 0)
	if len(report.Findings) != 0 || !report.Covers(model.Finding{Kind: KindOS, Subject: SubjectSecurityUpdates}) {
		t.Errorf("%+v", report.Findings)
	}
}

func TestOldLists(t *testing.T) {
	report := checkOS(t, "ubuntu-24.04", "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", fakeOSV{}, 5*24*time.Hour)
	if len(report.Findings) != 1 || report.Findings[0].Subject != SubjectOldLists || report.Findings[0].Current != "5" {
		t.Fatalf("%+v", report.Findings)
	}
	if report.Covers(model.Finding{Kind: KindOS, Subject: SubjectSecurityUpdates}) || !report.Covers(report.Findings[0]) {
		t.Error("covers")
	}
}

func TestUnknownLists(t *testing.T) {
	m := fakeMachine(t, sample(t, "debian-13", "os-release"), nil)
	writeFile(t, m.root, "var/lib/apt/lists/lock", "", 0)
	if _, known := m.listsUpdated(); known {
		t.Error("an emptied folder of lists is not fresh")
	}
}

func TestOSUnsupportedAndBroken(t *testing.T) {
	for release, note := range map[string]string{"ID=fedora\nVERSION_ID=43\n": "os_unsupported", "ID=debian\nVERSION_ID=13\n": "check_failed_os_updates"} {
		report, err := Run(context.Background(), []Check{fakeMachine(t, release, nil).osUpdates(fakeOSV{})})
		if err != nil || !slices.Equal(noteCodes(report), []string{note}) || report.Covers(model.Finding{Kind: KindOS}) {
			t.Error(note, report.Notes, err)
		}
	}
}

func TestEcosystem(t *testing.T) {
	for _, test := range []struct{ id, version, want string }{
		{"ubuntu", "24.04", "Ubuntu:24.04:LTS"}, {"ubuntu", "25.04", "Ubuntu:25.04"},
		{"ubuntu", "25.10", "Ubuntu:25.10"}, {"debian", "13", "Debian:13"},
	} {
		if got := osEcosystem(&System{ID: test.id, Version: test.version}); got != test.want {
			t.Error(got, test.want)
		}
	}
}

// The new kernel is a package of its own, so apt shows no old version.
func TestExploitedKernel(t *testing.T) {
	const line = "Inst linux-image-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n"
	const debian = "Inst linux-image-6.12.57+deb13-amd64 (6.12.57-1 Debian-Security:13/stable-security [amd64])\n"
	inst := func(name, version string) Installed {
		return Installed{Name: name, Version: version, Source: "linux-signed", SourceVersion: version}
	}
	for _, test := range []struct {
		name, line, running string
		system              System
		cves                map[string]string
		found, complete     bool
	}{
		{"ubuntu", line, "6.8.0-155-generic\n", System{ID: "ubuntu", Version: "24.04", Installed: []Installed{inst("linux-image-6.8.0-155-generic", "6.8.0-155.155")}},
			map[string]string{"Ubuntu:24.04:LTS linux@6.8.0-155.155": "CVE-2024-1086"}, true, true},
		{"still in the new one", line, "6.8.0-155-generic\n", System{ID: "ubuntu", Version: "24.04", Installed: []Installed{inst("linux-image-6.8.0-155-generic", "6.8.0-155.155")}},
			map[string]string{"Ubuntu:24.04:LTS linux@6.8.0-155.155": "CVE-2024-1086", "Ubuntu:24.04:LTS linux@6.8.0-163.163": "CVE-2024-1086"}, false, true},
		{"debian", debian, "6.12.43+deb13-amd64\n", System{ID: "debian", Version: "13", Installed: []Installed{
			{Name: "linux-image-6.12.43+deb13-amd64", Version: "6.12.43-1", Source: "linux-signed-amd64", SourceVersion: "6.12.43+1"}}},
			map[string]string{"Debian:13 linux@6.12.43-1": "CVE-2024-1086"}, true, true},
		{"unknown kernel", line, "6.8.0-custom\n", System{ID: "ubuntu", Version: "24.04"}, nil, false, false},
	} {
		upgrades, _, err := parseSimulation("1 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n" +
			"Inst x [1] (2 Ubuntu:24.04/noble-updates [amd64])\n" + test.line)
		if err != nil {
			t.Fatal(err)
		}
		m := fakeMachine(t, "", nil)
		writeFile(t, m.root, "proc/sys/kernel/osrelease", test.running, 0)
		data := fakeOSV{cves: test.cves, kev: []string{"CVE-2024-1086"}}
		found, complete := exploitedCVEs(context.Background(), data, &test.system, m.kernelUpgrades(&test.system, upgrades))
		if (len(found) == 1) != test.found || complete != test.complete {
			t.Errorf("%s: %v %v", test.name, found, complete)
		}
	}
}
