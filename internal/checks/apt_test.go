package checks

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestParseSimulation(t *testing.T) {
	for _, test := range []struct {
		system     string
		count, new int
	}{{"ubuntu-22.04", 54, 0}, {"ubuntu-24.04", 61, 6}, {"debian-13", 35, 0}} {
		upgrades, kept, err := parseSimulation(sample(t, test.system, "apt-get-s.txt"))
		if err != nil {
			t.Fatal(test.system, err)
		}
		added := 0
		for _, u := range upgrades {
			if u.old == "" {
				added++
			}
		}
		if len(upgrades) != test.count || added != test.new || len(kept) != 0 {
			t.Errorf("%s: %d upgrades, %d new, %d kept", test.system, len(upgrades), added, len(kept))
		}
	}
}

// The lines are of apt 3.3, from a simulation on a real system.
func TestKeptBack(t *testing.T) {
	_, kept, err := parseSimulation("The following packages have been kept back:\n" +
		"  libcuda1 libegl-nvidia0 libgl1-nvidia-glvnd-glx libgles-nvidia1\n  nvidia-smi\n" +
		"0 upgraded, 0 newly installed, 0 to remove and 5 not upgraded.\n")
	if err != nil || len(kept) != 5 || kept[4] != "nvidia-smi" {
		t.Error(kept, err)
	}
}

func TestCutSimulation(t *testing.T) {
	whole := sample(t, "debian-13", "apt-get-s.txt")
	summary := strings.Index(whole, "35 upgraded")
	for _, output := range []string{"", whole[:summary], whole[:len(whole)/2], whole[:strings.LastIndex(whole, "Inst ")+20]} {
		if _, _, err := parseSimulation(output); err == nil {
			t.Errorf("accepted %d bytes", len(output))
		}
	}
}

// The "Package files" of nginx.org are written after the real form of the
// sample of Ubuntu 24.04, there is no sample that has them.
const nginxRepositories = `Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://nginx.org/packages/ubuntu jammy/nginx amd64 Packages
     release o=nginx,a=stable,n=jammy,l=nginx,c=nginx,b=amd64
     origin nginx.org
 500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages
     release v=22.04,o=Ubuntu,a=jammy-security,n=jammy,l=Ubuntu,c=main,b=amd64
     origin security.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu jammy/main amd64 Packages
     release v=22.04,o=Ubuntu,a=jammy,n=jammy,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
Pinned packages:
`

func TestReadOrigins(t *testing.T) {
	m := fakeMachine(t, "", map[string]string{
		"apt-cache": nginxRepositories,
		"apt-cache names": sample(t, "ubuntu-22.04", "apt-cache-policy.txt") +
			"mine:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 100\n        100 /var/lib/dpkg/status\n",
	})
	got, err := m.readOrigins(context.Background(), []string{"nginx", "php8.1-cli", "openssl", "mine", "-o", "a b"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Origin{"nginx": OriginOther, "php-cli": OriginDistro, "php8.1-cli": OriginDistro, "openssl": OriginDistro}
	if !reflect.DeepEqual(got, want) || got["mine"] != OriginUnknown {
		t.Errorf("%v", got)
	}
}

func TestRepositoriesOfSample(t *testing.T) {
	whole := sample(t, "ubuntu-24.04", "apt-cache-policy-all.txt")
	labels, err := parseRepositories(whole)
	if err != nil || labels["http://archive.ubuntu.com/ubuntu noble/main amd64 Packages"] != "Ubuntu" {
		t.Error(labels, err)
	}
	if _, err := parseRepositories(whole[:len(whole)/2]); err == nil {
		t.Error("cut output was accepted")
	}
}

// A version that Ubuntu has, too, is fixed by Ubuntu, whatever comes after it.
func TestOriginInTwoRepositories(t *testing.T) {
	const output = "x:\n  Installed: 1\n  Version table:\n *** 1 500\n        500 http://ubuntu a\n        500 http://other b\n        100 /var/lib/dpkg/status\n"
	origins := map[string]Origin{}
	addOrigins(origins, output, map[string]string{"http://ubuntu a": "Ubuntu", "http://other b": "Other"})
	if origins["x"] != OriginDistro {
		t.Error(origins)
	}
}
