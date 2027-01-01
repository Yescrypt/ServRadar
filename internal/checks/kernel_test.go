package checks

import (
	"context"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func kernelImage(id, release, version string) Installed {
	source := "linux-signed"
	if id == "debian" {
		source = "linux-signed-amd64"
	}
	return Installed{Name: "linux-image-" + release, Version: version, Source: source, SourceVersion: version}
}

// The new kernel is a package of its own, so apt shows no old version.
func TestKernelChange(t *testing.T) {
	const debianText = "Linux version 6.1.0-38-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.1.147-1 (2025-08-02)\n"
	for _, test := range []struct {
		name, running, text string
		system              System
		want                change
	}{
		{"ubuntu", "6.8.0-155-generic\n", "", System{ID: "ubuntu", Installed: []Installed{kernelImage("ubuntu", "6.8.0-155-generic", "6.8.0-155.155")}},
			change{"linux", "6.8.0-155.155", "9"}},
		{"debian, same name", "6.1.0-38-amd64\n", debianText, System{ID: "debian", Installed: []Installed{kernelImage("debian", "6.1.0-38-amd64", "6.1.148-1")}},
			change{"linux", "6.1.147-1", "9"}},
		{"not from a package", "6.8.0-custom\n", "", System{ID: "ubuntu"}, change{}},
	} {
		m := fakeMachine(t, "", nil)
		writeFile(t, m.root, "proc/sys/kernel/osrelease", test.running, 0)
		writeFile(t, m.root, "proc/version", test.text, 0)
		if got := m.kernelChange(&test.system, "9"); got != test.want {
			t.Errorf("%s: %+v", test.name, got)
		}
	}
}

func TestNewKernelIsRated(t *testing.T) {
	simulation := "0 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n" +
		"Inst linux-image-6.8.0-163-generic (6.8.0-163.163 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n"
	data := fakeOSV{kev: []string{"CVE-2024-1086"}, cves: map[string]string{"Ubuntu:24.04:LTS linux@6.8.0-155.155": "CVE-2024-1086"}}
	report := checkOS(t, "ubuntu-24.04", simulation, data, 0)
	if len(report.Findings) != 1 || report.Findings[0].Severity != model.Red {
		t.Errorf("%+v %v", report.Findings, report.Notes)
	}
}

// An installed kernel protects nobody before it runs, and not every server
// writes /run/reboot-required.
func TestWaitingKernel(t *testing.T) {
	const packages = "linux-image-6.8.0-99-generic\t6.8.0-99.99\tlinux-signed\t6.8.0-99.99\tinstalled\n" +
		"linux-image-6.8.0-155-generic\t6.8.0-155.155\tlinux-signed\t6.8.0-155.155\tinstalled\n" +
		"linux-image-6.9.0-1-lowlatency\t6.9.0-1.1\tlinux-signed\t6.9.0-1.1\tinstalled\n" +
		"linux-image-generic\t6.8.0-155.155\tlinux-meta\t6.8.0-155.155\tinstalled\n"
	data := fakeOSV{kev: []string{"CVE-2024-1086"}, cves: map[string]string{"Ubuntu:24.04:LTS linux@6.8.0-99.99": "CVE-2024-1086"}}
	for _, test := range []struct {
		running string
		data    fakeOSV
		want    model.Severity
		unsure  bool
	}{
		{"6.8.0-155-generic", data, "", false},
		{"6.8.0-99-generic", data, model.Red, false},
		{"6.8.0-99-generic", fakeOSV{}, model.Yellow, false},
		{"6.8.0-99-generic", fakeOSV{gap: true}, model.Yellow, true},
		{"6.17.0-container-host", data, "", false},
	} {
		m := fakeMachine(t, "ID=ubuntu\nVERSION_ID=24.04\n", map[string]string{"dpkg-query": packages})
		writeFile(t, m.root, "proc/sys/kernel/osrelease", test.running+"\n", 0)
		result, err := m.reboot(context.Background(), test.data)
		if err != nil {
			t.Fatal(err)
		}
		if gone := test.running == "6.17.0-container-host"; gone != (result.Covers != nil && !result.Covers(model.Finding{})) || gone != (len(result.Notes) == 1 && result.Notes[0].Code == "kernel_unknown") {
			t.Errorf("%s: notes %v", test.running, result.Notes)
		}
		got, unsure := model.Severity(""), false
		for _, f := range result.Findings {
			got, unsure = f.Severity, f.Unsure
			if f.Names[0] != "linux-image-6.8.0-155-generic" {
				t.Error(f.Names)
			}
		}
		if got != test.want || unsure != test.unsure {
			t.Errorf("%s: %q %v, want %q %v", test.running, got, unsure, test.want, test.unsure)
		}
	}
}

// The file says that a restart is needed, but not how urgent it is.
func TestRebootWithoutTheKernel(t *testing.T) {
	const packages = "linux-image-6.8.0-155-generic\t6.8.0-155.155\tlinux-signed\t6.8.0-155.155\tinstalled\n"
	m := fakeMachine(t, "ID=ubuntu\nVERSION_ID=24.04\n", map[string]string{"dpkg-query": packages})
	writeFile(t, m.root, "proc/sys/kernel/osrelease", "6.8.0-99-generic\n", 0)
	writeFile(t, m.root, "run/reboot-required", "", 0)
	result, err := m.reboot(context.Background(), fakeOSV{})
	if err != nil || len(result.Findings) != 1 || !result.Findings[0].Unsure || len(result.Notes) != 1 {
		t.Errorf("%+v %v", result, err)
	}
}
