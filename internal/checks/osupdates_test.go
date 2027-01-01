package checks

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// fakeOSV knows CVEs by "source@version".
type fakeOSV struct {
	cves map[string]string
	kev  []string
	err  error
	gap  bool // nothing is known about any package
	part bool // OSV did not answer everything, old answers are used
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
		if f.gap || p.Version == "" {
			cves = append(cves, nil)
			continue
		}
		if cve := f.cves[p.Ecosystem+" "+p.Name+"@"+p.Version]; cve != "" {
			found = append(found, cve)
		}
		cves = append(cves, found)
	}
	return cves, !f.part, f.err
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
		if got[SubjectSecurityUpdates] != test.security || got[SubjectOtherRepository] != test.other ||
			!slices.Equal(noteCodes(report), []string{"os_updates_not_rated"}) { // fakeOSV knows nothing, as for an unknown release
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
		{"OSV does not know them", fakeOSV{gap: true}, false, []string{"os_updates_not_rated"}},
		{"OSV answers in part", fakeOSV{part: true}, false, []string{"os_updates_not_rated"}},
		{"OSV fails", fakeOSV{err: errors.New("down")}, false, []string{"os_updates_not_rated"}},
	} {
		report := checkOS(t, "ubuntu-22.04", simulation, test.data, 0)
		f := report.Findings
		i := slices.IndexFunc(f, func(f model.Finding) bool { return f.Subject == SubjectSecurityUpdates })
		if rated := len(test.notes) == 0; report.Covers(model.Finding{Kind: KindOS, Subject: SubjectSecurityUpdates}) != rated || f[i].Unsure == rated {
			t.Errorf("%s: an update that is not rated may be worse", test.name)
		}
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

// What apt itself does not call a security update can still be one.
func TestHiddenSecurityUpdates(t *testing.T) {
	const summary = "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	const held = "The following packages have been kept back:\n  libssl3\n0 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
	const old, new = "Ubuntu:22.04:LTS openssl@3.0.2-0ubuntu1.18", "Ubuntu:22.04:LTS openssl@3.0.2-0ubuntu1.31"
	ordinary := summary + "Inst libssl3 [3.0.2-0ubuntu1.18] (3.0.2-0ubuntu1.31 Ubuntu:22.04/jammy-updates [amd64])\n"
	cve := map[string]string{old: "CVE-2024-1"}
	kev := []string{"CVE-2024-1"}
	for _, test := range []struct {
		name, simulation string
		data             fakeOSV
		want             model.Severity
	}{
		{"fixes nothing", ordinary, fakeOSV{}, ""},
		{"contains an older fix", ordinary, fakeOSV{cves: cve}, model.Yellow},
		{"contains an urgent fix", ordinary, fakeOSV{cves: cve, kev: kev}, model.Red},
		{"does not fix it", ordinary, fakeOSV{cves: map[string]string{old: "CVE-2024-1", new: "CVE-2024-1"}, kev: kev}, ""},
		{"held back", held, fakeOSV{cves: cve}, ""}, // the new version is not known, a note tells the number
		{"held back and unknown", held, fakeOSV{gap: true}, ""},
		{"held back and attacked", held, fakeOSV{cves: cve, kev: kev}, model.Red},
	} {
		report := checkOS(t, "ubuntu-22.04", test.simulation, test.data, 0)
		got := model.Severity("")
		for _, f := range report.Findings {
			got = f.Severity
			if f.Subject != SubjectSecurityUpdates || !slices.Equal(f.Names, []string{"libssl3"}) {
				t.Errorf("%s: %+v", test.name, f)
			}
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
		if slices.Contains(noteCodes(report), "os_updates_not_rated") != test.data.gap {
			t.Errorf("%s: notes %v", test.name, report.Notes)
		}
	}
}
