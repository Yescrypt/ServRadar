package checks

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestAutomaticUpdates(t *testing.T) {
	const day = 24 * time.Hour
	on := sample(t, "ubuntu-24.04", "apt-config.txt")
	installed := "unattended-upgrades\t2\tunattended-upgrades\t2\tinstalled\n"
	other := "apt\t2\tapt\t2\tinstalled\n"
	for _, test := range []struct {
		name, config, packages string
		stamps                 map[string]time.Duration
		want                   string // subject and reasons
	}{
		{"on, no stamps yet", on, installed, nil, ""},
		{"on and running", on, installed, map[string]time.Duration{"update-stamp": day, "upgrade-stamp": day}, ""},
		{"stopped", on, installed, map[string]time.Duration{"update-stamp": day, "upgrade-stamp": 9 * day}, "not_running auto_update_stale"},
		{"every 14 days", on + `APT::Periodic::Unattended-Upgrade "14";` + "\n", installed, map[string]time.Duration{"update-stamp": day, "upgrade-stamp": 9 * day}, ""},
		{"last value counts", on + `APT::Periodic::Unattended-Upgrade "0";` + "\n", installed, nil, "off auto_update_off"},
		{"all switched off", sample(t, "ubuntu-22.04", "apt-config.txt"), installed, nil, "off auto_update_off"},
		{"switched off for everything", on + `APT::Periodic::Enable "0";` + "\n", installed, nil, "off auto_update_off"},
		{"not installed", on, other, nil, "off auto_update_not_installed"},
		{"debian image", sample(t, "debian-13", "apt-config.txt"), other, nil, "off auto_update_not_installed auto_update_off"},
	} {
		m := fakeMachine(t, "ID=ubuntu\nVERSION_ID=24.04\n", map[string]string{"apt-config": test.config, "dpkg-query": test.packages})
		for stamp, age := range test.stamps {
			writeFile(t, m.root, "var/lib/apt/periodic/"+stamp, "", age)
		}
		result, err := m.automaticUpdates(context.Background())
		if err != nil {
			t.Fatal(test.name, err)
		}
		got := ""
		for _, f := range result.Findings {
			got += f.Subject + " " + strings.Join(f.Reasons, " ")
		}
		if got != test.want {
			t.Errorf("%s: %q", test.name, got)
		}
		if never := test.name == "on, no stamps yet"; never != (len(result.Notes) == 1 && !result.Covers(model.Finding{})) {
			t.Errorf("%s: notes %v", test.name, result.Notes)
		}
	}
}

func TestCutConfig(t *testing.T) {
	m := fakeMachine(t, "ID=debian\nVERSION_ID=13\n", map[string]string{"apt-config": `APT::Periodic "`, "dpkg-query": "a\t1\ta\t1\tinstalled\n"})
	if _, err := m.automaticUpdates(context.Background()); err == nil {
		t.Error("cut output was accepted")
	}
}

func TestReboot(t *testing.T) {
	m := fakeMachine(t, "ID=fedora\nVERSION_ID=43\n", nil)
	if result, err := m.reboot(context.Background(), fakeOSV{}); err != nil || len(result.Findings) != 0 {
		t.Fatal(result, err)
	}
	writeFile(t, m.root, "run/reboot-required", "", 0)
	writeFile(t, m.root, "run/reboot-required.pkgs", "linux-base\n\x1b[31mevil\nlinux-base\n"+strings.Repeat("a", 500)+"\n", 0)
	result, err := m.reboot(context.Background(), fakeOSV{})
	if err != nil || len(result.Findings) != 1 {
		t.Fatal(result, err)
	}
	names := result.Findings[0].Names
	if len(names) != 3 || !slices.Contains(names, "linux-base") || !slices.Contains(names, "[31mevil") || len([]rune(names[1])) > 80 {
		t.Errorf("%q", names)
	}
}

func TestRestart(t *testing.T) {
	for _, test := range []struct {
		units, warnings []string
		findings        int
		covered         bool
	}{
		{nil, nil, 0, true}, {[]string{"nginx.service", "cron.service"}, nil, 1, true}, {nil, []string{"x"}, 0, false},
	} {
		services := func(context.Context) ([]model.Service, []string, error) {
			list := []model.Service{}
			for _, unit := range test.units {
				list = append(list, model.Service{Unit: unit})
			}
			return list, test.warnings, nil
		}
		report, err := Run(context.Background(), fakeMachine(t, "", nil).autoUpdate(fakeOSV{}, services)[2:])
		if err != nil || len(report.Findings) != test.findings || report.Covers(model.Finding{Kind: KindRestart}) != test.covered {
			t.Error(test, report, err)
		}
		if test.findings == 1 && !slices.Equal(report.Findings[0].Names, []string{"cron.service", "nginx.service"}) {
			t.Error(report.Findings[0].Names)
		}
	}
	// Nobody must be told to restart the session that he sits in.
	f := judgeServices([]model.Service{{Unit: "user-1000.slice"}, {Unit: ""}}, nil).Findings
	if len(f) != 1 || len(f[0].Names) != 0 || !slices.Equal(f[0].Reasons, []string{ReasonRestartSessions}) {
		t.Errorf("%+v", f)
	}
}
