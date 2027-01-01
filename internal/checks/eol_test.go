package checks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

var eolNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

// eolSamples reads the real answers of endoflife.date.
func eolSamples(t *testing.T, checked time.Time) map[string]feeds.Lifecycle {
	t.Helper()
	all := map[string]feeds.Lifecycle{}
	for _, product := range []string{"ubuntu", "debian", "php", "nodejs", "python", "django",
		"laravel", "postgresql", "mysql", "mariadb", "redis"} {
		body, err := os.ReadFile("../../testdata/feeds/eol-" + product + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var answer struct {
			Result struct {
				Releases []struct {
					Name, EolFrom string
					IsEol, IsLts  bool
				}
			}
		}
		if err := json.Unmarshal(body, &answer); err != nil {
			t.Fatal(err)
		}
		l := feeds.Lifecycle{Product: product, CheckedAt: checked}
		for _, r := range answer.Result.Releases {
			ends, _ := time.Parse(time.DateOnly, r.EolFrom)
			l.Releases = append(l.Releases, feeds.Release{Name: r.Name, EndsAt: ends, Ended: r.IsEol, LTS: r.IsLts})
		}
		all[product] = l
	}
	return all
}

// eolInput is a server where everything can be read and nothing is installed.
func eolInput(t *testing.T) EOLInput {
	samples := eolSamples(t, eolNow)
	return EOLInput{
		System: func(context.Context) (*System, error) { return &System{ID: "ubuntu", Version: "24.04"}, nil },
		Origins: func(context.Context, []string) (map[string]Origin, error) {
			return map[string]Origin{}, nil
		},
		Lifecycles: func(context.Context) (map[string]feeds.Lifecycle, error) { return samples, nil },
		Server:     assess.Server{ProjectsRead: true, NetworkRead: true},
		NVM:        func(context.Context) ([]string, error) { return nil, nil },
		Now:        eolNow,
	}
}

func eolResult(t *testing.T, in EOLInput) Result {
	t.Helper()
	result, err := EOL(in).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func eolSystem(in *EOLInput, id, version string, installed ...Installed) {
	in.System = func(context.Context) (*System, error) {
		return &System{ID: id, Version: version, Installed: installed}, nil
	}
}

func eolOrigin(in *EOLInput, origin Origin) {
	in.Origins = func(_ context.Context, names []string) (map[string]Origin, error) {
		all := map[string]Origin{}
		for _, name := range names {
			all[name] = origin
		}
		return all, nil
	}
}

func eolContainer(name, image, variable, version string) model.Container {
	return model.Container{Name: name, Image: image, State: "running", Versions: map[string]string{variable: version}}
}

func eolNoted(r Result, code, value string) bool {
	return slices.ContainsFunc(r.Notes, func(n assess.Note) bool {
		if n.Code != code {
			return false
		}
		for _, v := range n.Params {
			return v == value
		}
		return value == ""
	})
}

func TestEOLContainers(t *testing.T) {
	tests := []struct {
		image, variable, version string
		product, target          string
		severity                 model.Severity // empty: no finding
	}{
		{"php:8.1", "PHP_VERSION", "8.1.27", "php", "8.6", model.Yellow},
		{"php:8.2", "PHP_VERSION", "8.2.1", "php", "8.6", model.Grey}, // ends today
		{"php:8.3", "PHP_VERSION", "8.3.1", "", "", ""},
		{"node:20", "NODE_VERSION", "20.11.1", "nodejs", "26", model.Yellow},
		{"python:3.10", "PYTHON_VERSION", "3.10.14", "python", "3.15", model.Yellow},
		{"postgres:14", "PG_VERSION", "14.13-1.pgdg120+1", "postgresql", "19", model.Yellow},
		{"postgres:16", "PG_MAJOR", "16", "", "", ""},
		{"mysql:8.3", "MYSQL_VERSION", "8.3.0-1.el9", "mysql", "26.10", model.Yellow},
		{"mysql:8.4", "MYSQL_VERSION", "8.4.2-1.el9", "", "", ""},
		{"mariadb:11.4", "MARIADB_VERSION", "1:11.4.2+maria~ubu2404", "", "", ""},
		{"mariadb:11.3", "MARIADB_VERSION", "1:11.3.2+maria~ubu2204", "mariadb", "13.1", model.Yellow},
		{"mariadb:11.4", "MYSQL_VERSION", "1:11.4.2+maria~ubu2404", "", "", ""},
		{"redis:7.2", "REDIS_VERSION", "7.2.5", "", "", ""},
	}
	for _, test := range tests {
		in := eolInput(t)
		in.Server.Containers = []model.Container{eolContainer("app", test.image, test.variable, test.version)}
		got := eolResult(t, in)
		if test.severity == "" {
			if len(got.Findings) != 0 || len(got.Notes) != 0 {
				t.Errorf("%s: %+v %+v", test.image, got.Findings, got.Notes)
			}
			continue
		}
		if len(got.Findings) != 1 {
			t.Errorf("%s: %+v %+v", test.image, got.Findings, got.Notes)
			continue
		}
		f := got.Findings[0]
		if f.Subject != test.product || f.Severity != test.severity || f.Target != test.target ||
			f.Current != test.version || f.Container != "app" || f.EndsAt.IsZero() ||
			f.Fingerprint != model.Fingerprint(KindEOL, "docker/app", test.product) {
			t.Errorf("%s: %+v", test.image, f)
		}
	}
}

func TestEOLDays(t *testing.T) {
	for _, test := range []struct {
		now  time.Time
		want int
	}{
		{time.Date(2027, 1, 30, 23, 0, 0, 0, time.UTC), 0}, // 90 days left
		{time.Date(2027, 1, 31, 1, 0, 0, 0, time.UTC), 1},  // 89
	} {
		in := eolInput(t)
		in.Now = test.now
		in.Server.Containers = []model.Container{eolContainer("app", "node", "NODE_VERSION", "22.1.0")}
		got := eolResult(t, in)
		if len(got.Findings) != test.want {
			t.Errorf("%s: %+v", test.now, got.Findings)
		}
	}
}

func TestMatchRelease(t *testing.T) {
	releases := []feeds.Release{{Name: "2"}, {Name: "20"}, {Name: "8"}, {Name: "8.1"}}
	for version, want := range map[string]string{
		"20.11.1": "20", "v20": "20", "8.1.27": "8.1", "1:8.1.2-1ubuntu2": "8.1", "8.10": "8", "3": "", "dev-main": "",
	} {
		if got, _ := matchRelease(releases, version); got.Name != want {
			t.Errorf("%s: %q, want %q", version, got.Name, want)
		}
	}
}

func TestEOLOperatingSystem(t *testing.T) {
	in := eolInput(t)
	eolSystem(&in, "ubuntu", "23.10")
	got := eolResult(t, in)
	if len(got.Findings) != 1 || got.Findings[0].Subject != "ubuntu" || got.Findings[0].Target != "26.04" ||
		!slices.Equal(got.Findings[0].Reasons, []string{"eol_ended", "eol_paid_support"}) {
		t.Fatalf("%+v %+v", got.Findings, got.Notes)
	}
	in.ESM = func() (bool, bool) { return true, true }
	if got := eolResult(t, in); len(got.Findings) != 0 || !got.Covers(model.Finding{Subject: "ubuntu"}) {
		t.Errorf("with ESM: %+v", got.Findings)
	}
	eolSystem(&in, "debian", "11")
	if got := eolResult(t, in); len(got.Findings) != 1 || got.Findings[0].Target != "13" {
		t.Errorf("debian: %+v", got.Findings)
	}
}

func TestEOLPackages(t *testing.T) {
	in := eolInput(t)
	eolSystem(&in, "ubuntu", "24.04",
		Installed{Name: "php8.1-cli", Version: "8.1.2-1ubuntu2.19"},
		Installed{Name: "php8.1-fpm", Version: "8.1.2-1ubuntu2.19"},
		Installed{Name: "vim", Version: "9"})
	old := model.Finding{Subject: "php"}

	eolOrigin(&in, OriginDistro)
	if got := eolResult(t, in); len(got.Findings) != 0 || len(got.Notes) != 0 || !got.Covers(old) {
		t.Errorf("PHP of Ubuntu: %+v %+v", got.Findings, got.Notes)
	}
	eolOrigin(&in, OriginOther)
	got := eolResult(t, in)
	if len(got.Findings) != 1 || got.Findings[0].Current != "8.1.2-1ubuntu2.19" ||
		got.Findings[0].Fingerprint != model.Fingerprint(KindEOL, "", "dpkg/php/8.1") {
		t.Errorf("foreign PHP: %+v", got.Findings)
	}
	eolOrigin(&in, OriginUnknown)
	got = eolResult(t, in)
	if len(got.Findings) != 0 || !eolNoted(got, "eol_origin_unknown", "php8.1-cli") || got.Covers(old) {
		t.Errorf("unknown: %+v %+v", got.Findings, got.Notes)
	}
	in.Origins = func(context.Context, []string) (map[string]Origin, error) { return nil, errors.New("no apt") }
	got = eolResult(t, in)
	if !eolNoted(got, "eol_origin_unknown", "") || got.Covers(old) || !got.Covers(model.Finding{Subject: "ubuntu"}) {
		t.Errorf("no origins: %+v", got.Notes)
	}
}

func TestEOLProjects(t *testing.T) {
	in := eolInput(t)
	django := func(version string) model.Package {
		return model.Package{Ecosystem: "PyPI", Name: "Django", Version: version}
	}
	in.Server.Projects = []model.Project{
		{ID: "a", Name: "shop", Path: "/srv/shop", Source: model.SourceInstalled, OnlyRunning: true,
			Packages: []model.Package{django("6.0.1"), django("4.2.16"), django("5.2")}},
		{ID: "b", Name: "web", ContainerID: "c", Source: model.SourceLock, Incomplete: true, Packages: []model.Package{
			{Ecosystem: "Packagist", Name: "laravel/framework", Version: "v11.1.0"},
			{Ecosystem: "PyPI", Name: "django", Version: "3.2", Dev: true}}},
	}
	got := eolResult(t, in)
	if len(got.Findings) != 2 {
		t.Fatalf("%+v", got.Findings)
	}
	shop, web := got.Findings[0], got.Findings[1]
	if shop.Subject != "django" || shop.ProjectID != "a" || shop.Severity != model.Yellow || shop.Current != "4.2.16" ||
		shop.Target != "5.2" || !shop.OnlyRunning || shop.Path != "/srv/shop" ||
		shop.Fingerprint != model.Fingerprint(KindEOL, "a", "django") {
		t.Errorf("%+v", shop)
	}
	if web.Subject != "laravel" || web.Container != "web" || web.Target != "13" {
		t.Errorf("%+v", web)
	}
	gone := model.Finding{Subject: "django", ProjectID: "z"}
	stopped := model.Finding{Subject: "django", ProjectID: "z", OnlyRunning: true}
	if !got.Covers(shop) || got.Covers(web) || !got.Covers(gone) || got.Covers(stopped) {
		t.Error("covers of projects is wrong")
	}
	in.Server.Unchecked = []model.Unchecked{{Path: "/"}}
	if eolResult(t, in).Covers(gone) {
		t.Error("a place was not checked")
	}
}

func TestEOLContainerCovers(t *testing.T) {
	in := eolInput(t)
	stopped := eolContainer("db", "postgres", "PG_MAJOR", "13")
	stopped.State = "exited"
	in.Server.Containers = []model.Container{stopped}
	got := eolResult(t, in)
	old := model.Finding{Subject: "postgresql", Container: "db"}
	if len(got.Findings) != 0 || got.Covers(old) || !got.Covers(model.Finding{Subject: "php", Container: "removed"}) {
		t.Errorf("%+v", got.Findings)
	}
	in.Server.NetworkRead = false
	if eolResult(t, in).Covers(model.Finding{Subject: "php", Container: "removed"}) {
		t.Error("containers were not read")
	}
}

func TestEOLNVM(t *testing.T) {
	in := eolInput(t)
	in.NVM = func(context.Context) ([]string, error) { return []string{"v18.20.4", "v18.1.0", "v24.0.0"}, nil }
	got := eolResult(t, in)
	if len(got.Findings) != 1 || got.Findings[0].Current != "v18.20.4, v18.1.0" || got.Findings[0].Severity != model.Yellow ||
		!slices.Equal(got.Findings[0].Reasons, []string{"eol_ended", "eol_nvm"}) {
		t.Fatalf("%+v", got.Findings)
	}
	in.NVM = func(context.Context) ([]string, error) { return nil, errors.New("closed") }
	old := got.Findings[0]
	got = eolResult(t, in)
	if !eolNoted(got, "eol_nvm_unknown", "") || got.Covers(old) {
		t.Errorf("%+v", got.Notes)
	}
}

func TestEOLUnknownAndOld(t *testing.T) {
	in := eolInput(t)
	samples := eolSamples(t, eolNow.Add(-8*24*time.Hour))
	samples["redis"] = feeds.Lifecycle{}
	in.Lifecycles = func(context.Context) (map[string]feeds.Lifecycle, error) { return samples, nil }
	in.Server.Containers = []model.Container{
		eolContainer("a", "redis", "REDIS_VERSION", "6.0"), eolContainer("b", "redis", "REDIS_VERSION", "6.0"),
		eolContainer("c", "php", "PHP_VERSION", "99.0"), eolContainer("d", "php", "PHP_VERSION", "8.3"),
	}
	got := eolResult(t, in)
	if len(got.Findings) != 0 || len(got.Notes) != 3 || !eolNoted(got, "eol_unknown", "redis") ||
		!eolNoted(got, "eol_unknown", "php") || !eolNoted(got, "eol_old", "8") {
		t.Errorf("%+v %+v", got.Findings, got.Notes)
	}
	if got.Covers(model.Finding{Subject: "redis", Container: "a"}) {
		t.Error("unknown is covered")
	}
}

func TestEOLNoSystem(t *testing.T) {
	in := eolInput(t)
	in.System = func(context.Context) (*System, error) { return nil, errors.New("no dpkg") }
	in.Server.Containers = []model.Container{eolContainer("app", "php", "PHP_VERSION", "8.1")}
	got := eolResult(t, in)
	if len(got.Findings) != 1 || !eolNoted(got, "eol_system_unknown", "") ||
		got.Covers(model.Finding{Subject: "ubuntu"}) || got.Covers(model.Finding{Subject: "php"}) {
		t.Errorf("%+v %+v", got.Findings, got.Notes)
	}
}

func TestEOLCut(t *testing.T) {
	in := eolInput(t)
	for i := range eolMost + 3 {
		in.Server.Containers = append(in.Server.Containers, eolContainer(strconv.Itoa(i), "php", "PHP_VERSION", "8.1"))
	}
	got := eolResult(t, in)
	if len(got.Findings) != eolMost || !eolNoted(got, "eol_cut", "3") || got.Covers(got.Findings[0]) {
		t.Errorf("%d %+v", len(got.Findings), got.Notes)
	}
}

func TestEOLBlind(t *testing.T) {
	in := eolInput(t)
	in.Server.ProjectsRead, in.Server.NetworkRead = false, false
	in.Server.Projects = []model.Project{{ID: "x", Name: "shop", Stack: "php", Source: model.SourceNone}}
	codes := []string{}
	for _, n := range eolResult(t, in).Notes {
		codes = append(codes, n.Code)
		if n.Code == "versions_unknown" && (n.Params["project"] != "shop" || n.Params["stack"] != "PHP") {
			t.Errorf("params: %v", n.Params)
		}
	}
	if !slices.Contains(codes, "projects_unknown") || !slices.Contains(codes, "network_unknown") || !slices.Contains(codes, "versions_unknown") {
		t.Errorf("silent about what was not read: %q", codes)
	}
}
