package scan

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// fakeData knows one problem of lodash 4.17.20.
type fakeData struct{ Databases }

func (fakeData) Packages(_ context.Context, packages []model.Package) ([]feeds.PackageResult, bool, error) {
	results := []feeds.PackageResult{}
	for _, p := range packages {
		result := feeds.PackageResult{Package: p, CheckedAt: time.Now()}
		if p.Version == "4.17.20" {
			result.Vulns = []feeds.Vulnerability{{ID: "GHSA-1", Severity: "critical", Complete: true,
				Affected: []feeds.Affected{{Ecosystem: p.Ecosystem, Name: p.Name, Ranges: []feeds.Range{{Introduced: "0", Fixed: "4.17.21"}}}}}}
		}
		results = append(results, result)
	}
	return results, true, nil
}
func (fakeData) OSVUpdated(context.Context) error { return nil }
func (fakeData) KEV(context.Context) (feeds.KEV, error) {
	return feeds.KEV{CheckedAt: time.Now()}, nil
}
func (fakeData) EPSS(context.Context, []string) (map[string]feeds.Probability, error) {
	return nil, nil
}
func (fakeData) ReleaseDate(context.Context, model.Package) (feeds.ReleaseDate, error) {
	return feeds.ReleaseDate{Known: true, At: time.Now().AddDate(-1, 0, 0)}, nil
}

// project has started long ago, its packages changed at another time.
func project(id, version string, changed time.Time) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"path":"/srv/%s","ecosystem":"npm","source":"installed","running":"yes","started_at":"2026-01-01T00:00:00Z",
		"manifest_at":%q,"packages":[{"ecosystem":"npm","name":"lodash","version":%q}]}`, id, id, id, changed.Format(time.RFC3339), version)
}

func TestRecheck(t *testing.T) {
	before, after := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name, projects string
		want           Outcome
		open           int // of the two findings
		scanned        int // open after a whole scan of the same server
	}{
		{"not done", answer("[" + project("p1", "4.17.20", before) + "," + project("p2", "4.17.20", before) + "]"), Still, 2, 2},
		{"done", answer("[" + project("p1", "4.17.21", before) + "," + project("p2", "4.17.21", before) + "]"), Solved, 1, 0},
		{"not restarted", answer("[" + project("p1", "4.17.21", after) + "," + project("p2", "4.17.21", before) + "]"), Restart, 2, 1},
		{"collector fails", failed, Unknown, 2, 2},
	} {
		saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer saved.Close()
		input := func(projects string) Input {
			return Input{Config: config.Config{Checks: config.Checks{Packages: true}}, Saved: saved, Data: fakeData{}, Now: time.Now(),
				Socket: fakeCollector(t, map[string]string{"projects": projects, "ports": answer("[]"), "containers": answer("[]")})}
		}
		first, err := Run(t.Context(), input(answer("["+project("p1", "4.17.20", before)+","+project("p2", "4.17.20", before)+"]")))
		if err != nil || len(first.Findings) != 2 {
			t.Fatal(first, err)
		}
		count := func() int {
			list, err := saved.Findings(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return len(list)
		}
		f := first.Findings[0]
		if f.ProjectID != "p1" {
			f = first.Findings[1]
		}
		in := input(test.projects)
		in.Config.Checks = config.Checks{} // the owner asks for it, whatever is switched off
		got, err := Recheck(t.Context(), in, f)
		if err != nil || got.Outcome != test.want || got.Finding.Subject != "lodash" {
			t.Errorf("%s: %+v, %v", test.name, got, err)
		}
		if n := count(); n != test.open {
			t.Errorf("%s: %d are open, want %d", test.name, n, test.open)
		}
		if _, err := Run(t.Context(), input(test.projects)); err != nil {
			t.Fatal(err)
		}
		if n := count(); n != test.scanned {
			t.Errorf("%s: %d are open after a scan, want %d", test.name, n, test.scanned)
		}
	}
}

func TestRecheckOfAPort(t *testing.T) {
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	input := func(address string) Input {
		ports := answer(fmt.Sprintf(`[{"proto":"tcp","address":%q,"port":6379,"process":"redis-server"}]`, address))
		return Input{Config: config.Config{Checks: config.Checks{Ports: true}}, Saved: saved, Now: time.Now(),
			Socket: fakeCollector(t, map[string]string{"projects": answer("[]"), "ports": ports, "containers": answer("[]")})}
	}
	first, err := Run(t.Context(), input("0.0.0.0"))
	if err != nil || len(first.Findings) != 1 {
		t.Fatal(first, err)
	}
	for address, want := range map[string]Outcome{"0.0.0.0": Still, "127.0.0.1": Solved} {
		if got, err := Recheck(t.Context(), input(address), first.Findings[0]); err != nil || got.Outcome != want {
			t.Errorf("%s: %+v, %v", address, got, err)
		}
	}
}

func TestMayRunOldCode(t *testing.T) {
	f := model.Finding{ProjectID: "p"}
	for _, test := range []struct {
		project model.Project
		want    bool
	}{
		{model.Project{ID: "p", Stack: "node", Running: "unknown"}, true},
		{model.Project{ID: "p", Stack: "node", Running: "yes"}, true},
		{model.Project{ID: "p", Stack: "node", Running: "yes", StartedAt: time.Now()}, false},
		{model.Project{ID: "p", Stack: "node", Running: "no"}, false},
		{model.Project{ID: "p", Stack: "php", Running: "unknown"}, false},
		{model.Project{ID: "q", Stack: "node", Running: "unknown"}, false},
	} {
		if got := mayRunOldCode(assess.Server{Projects: []model.Project{test.project}}, f); got != test.want {
			t.Errorf("%+v: %v", test.project, got)
		}
	}
}
