//go:build live

package feeds

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// These tests ask the real sources: go test -tags live -run Live ./internal/feeds
// They show when a source changes its answers. CI does not run them.

func liveFeeds(t *testing.T) *Feeds {
	t.Helper()
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { saved.Close() })
	return New(saved, "test", nil)
}

func TestLivePackages(t *testing.T) {
	f := liveFeeds(t)
	// One known vulnerability for each package.
	want := map[model.Package]string{
		{Ecosystem: "npm", Name: "next", Version: "15.0.0"}:                          "CVE-2025-29927",
		{Ecosystem: "Packagist", Name: "laravel/framework", Version: "8.0.0"}:        "CVE-2024-52301",
		{Ecosystem: "PyPI", Name: "django", Version: "3.2.0"}:                        "CVE-2021-45115",
		{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl", Version: "3.0.13-0ubuntu3"}: "CVE-2024-13176",
	}
	packages := []model.Package{{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}}
	for p := range want {
		packages = append(packages, p)
	}
	results, complete, err := f.Packages(t.Context(), packages)
	if err != nil || !complete || len(results) != len(packages) {
		t.Fatalf("%d results, %v", len(results), err)
	}
	for i, result := range results {
		if result.Package != packages[i] || result.Reason != "" || result.CheckedAt.IsZero() {
			t.Errorf("%v: not checked: %q", packages[i], result.Reason)
		}
		if i == 0 {
			if len(result.Vulns) != 0 {
				t.Errorf("left-pad has %d vulnerabilities", len(result.Vulns))
			}
			continue
		}
		if !slices.ContainsFunc(result.Vulns, func(v Vulnerability) bool {
			return v.Complete && slices.Contains(v.CVEs, want[result.Package])
		}) {
			t.Errorf("%v: %s is missing among %d", result.Package, want[result.Package], len(result.Vulns))
		}
	}
}

func TestLiveKEVAndEPSS(t *testing.T) {
	f := liveFeeds(t)
	kev, err := f.KEV(t.Context())
	if err != nil || len(kev.CVEs) < 1500 || kev.CVEs["CVE-2021-44228"].AddedAt.IsZero() {
		t.Errorf("KEV has %d entries, %v", len(kev.CVEs), err)
	}
	epss, err := f.EPSS(t.Context(), []string{"CVE-2021-44228", "CVE-2099-99999"})
	if err != nil || epss["CVE-2021-44228"].Value < 0.5 || epss["CVE-2099-99999"].Known {
		t.Errorf("EPSS gives %+v, %v", epss, err)
	}
}

func TestLiveLifecycles(t *testing.T) {
	products, err := liveFeeds(t).Lifecycles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ubuntu", "debian", "php", "nodejs", "python", "django", "laravel",
		"postgresql", "mysql", "mariadb", "redis", "nginx"} {
		if p := products[name]; len(p.Releases) == 0 || p.CheckedAt.IsZero() {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestLiveReleaseDates(t *testing.T) {
	f := liveFeeds(t)
	for _, p := range []model.Package{
		{Ecosystem: "npm", Name: "next", Version: "15.2.3"},
		{Ecosystem: "npm", Name: "@babel/core", Version: "7.26.0"},
		{Ecosystem: "PyPI", Name: "django", Version: "4.2.16"},
		{Ecosystem: "Packagist", Name: "laravel/framework", Version: "v11.0.0"},
	} {
		date, err := f.ReleaseDate(t.Context(), p)
		if err != nil || !date.Known || date.At.Year() < 2024 {
			t.Errorf("%v: %+v %v", p, date, err)
		}
	}
}

// The largest records that were seen. A limit that is too small would make OSV
// look out of date for ever.
func TestLiveLargeRecords(t *testing.T) {
	f := liveFeeds(t)
	for _, id := range []string{"USN-8575-1", "USN-8875-1", "USN-8961-1", "USN-9907-1"} {
		w := &osvWanted{id: id}
		if f.osvFetch(t.Context(), w); w.failed || w.detail == nil {
			t.Errorf("%s could not be fetched", id)
		}
	}
}
