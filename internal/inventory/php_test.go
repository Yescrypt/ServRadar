package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// show writes the packages as "name@version", dev ones with a star.
func show(found *Found) string {
	list := []string{}
	for _, p := range found.Packages {
		item := p.Name + "@" + p.Version
		if p.Dev {
			item += "*"
		}
		list = append(list, item)
	}
	return strings.Join(list, " ")
}

const lockOne = `{"packages":[{"name":"a/lock","version":"1.0"}]}`

func TestReadPHPSources(t *testing.T) {
	const installed = "vendor/composer/installed.json"
	cases := []struct {
		name     string
		files    map[string]string
		source   string
		want     string
		warnings int // and notes
	}{
		{"composer 2, dev names last", map[string]string{installed: `{"packages":[
			{"name":"A/Main","version":"v1.2.3"},{"name":"a/test","version":"dev-main"},
			{"name":"a/local","version":"1.0","dist":{"type":"path"}}],
			"dev":true,"dev-package-names":["a/test"]}`, "composer.lock": lockOne},
			model.SourceInstalled, "a/main@1.2.3 a/test@dev-main*", 0},
		{"composer 2, dev names first", map[string]string{installed: `{"dev-package-names":["a/test"],"packages":[{"name":"a/test","version":"v2"}]}`},
			model.SourceInstalled, "a/test@2*", 0},
		{"composer 1", map[string]string{installed: `[{"name":"a/one","version":"vx"},{"name":"a/meta","version":"1","type":"metapackage"}]`},
			model.SourceInstalled, "a/meta@1 a/one@vx", 0},
		{"installed.json hides a package", map[string]string{installed: `{"packages":[{"name":"a/one","version":"1"}]}`,
			"vendor/a/one/composer.json": "{}", "vendor/A/Lock/composer.json": "{}", "vendor/bin/x": "", "composer.lock": lockOne},
			model.SourceInstalled, "a/lock@1.0 a/one@1", 1},
		{"installed.json hides a package and there is no lock", map[string]string{installed: `[]`, "vendor/a/lock/composer.json": "{}"},
			model.SourceInstalled, "", 1},
		{"the lock does not know all hidden packages", map[string]string{installed: `[]`, "vendor/a/lock/composer.json": "{}",
			"vendor/a/other/composer.json": "{}", "composer.lock": lockOne}, model.SourceInstalled, "a/lock@1.0", 1},
		{"lock", map[string]string{"composer.lock": `{"packages-dev":[{"name":"a/d","version":"1"}],"packages":[{"name":"a/m","version":"2"}]}`},
			model.SourceLock, "a/d@1* a/m@2", 0},
		{"broken installed", map[string]string{installed: `{"packages":[{"name":"a/half","version":"1"},`, "composer.lock": lockOne},
			model.SourceLock, "a/lock@1.0", 1},
		{"deeply nested", map[string]string{installed: strings.Repeat("[", 10_000), "composer.lock": `{"x":` + strings.Repeat("[", 10_001)},
			model.SourceNone, "", 3},
		{"no package list", map[string]string{"composer.lock": `{}`}, model.SourceNone, "", 2},
		{"only composer.json", map[string]string{"composer.json": `{}`}, model.SourceNone, "", 1},
		{"hostile names", map[string]string{"composer.lock": `{"packages":[{"name":"<b>/x","version":"1"},
			{"name":"a\n/b","version":"1"},{"name":"../x","version":"1"},{"name":"a/` + "\xff" + `","version":"1"}]}`},
			model.SourceLock, "", 1},
	}
	for _, c := range cases {
		found := readPHP(t.Context(), testFolder(t, c.files))
		if found == nil || found.Source != c.source || show(found) != c.want || len(found.Warnings)+len(found.Notes) != c.warnings {
			t.Errorf("%s: %+v", c.name, found)
			continue
		}
		if wantNote := c.name == "installed.json hides a package"; (len(found.Notes) == 1) != wantNote || found.Incomplete() != (c.warnings > 0 && !wantNote) {
			t.Errorf("%s: incomplete %v, warnings %q, notes %q", c.name, found.Incomplete(), found.Warnings, found.Notes)
		}
		if c.source != model.SourceNone && found.ManifestAt.IsZero() {
			t.Errorf("%s: no time", c.name)
		}
	}
	if found := readPHP(t.Context(), testFolder(t, map[string]string{"package.json": "{}"})); found != nil {
		t.Errorf("not PHP: %+v", found)
	}
}

func TestReadPHPDangerousFiles(t *testing.T) {
	passwd := testFolder(t, map[string]string{"composer.json": "{}"})
	fifo := testFolder(t, nil)
	vendor := testFolder(t, map[string]string{"composer.lock": lockOne})
	outside := testFolder(t, map[string]string{"composer/installed.json": `[{"name":"a/secret","version":"1"}]`})
	if err := os.Symlink("/etc/passwd", filepath.Join(passwd.Name(), "composer.lock")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifo.Name(), "composer.lock"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside.Name(), filepath.Join(vendor.Name(), "vendor")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []*os.Root{passwd, fifo} {
		if found := readPHP(t.Context(), dir); found.Source != model.SourceNone || len(found.Packages) != 0 {
			t.Errorf("%+v", found)
		}
	}
	if found := readPHP(t.Context(), vendor); show(found) != "a/lock@1.0" || len(found.Warnings) != 1 {
		t.Errorf("vendor link: %+v", found)
	}
}

func TestReadPHPLimits(t *testing.T) {
	var list strings.Builder
	for i := range maxPackages + 5 {
		fmt.Fprintf(&list, `{"name":"a/b","version":"%d"},`, i)
	}
	dir := testFolder(t, map[string]string{"composer.lock": `{"packages":[` + list.String() + `{}]}`})
	found := readPHP(t.Context(), dir)
	if found.Source != model.SourceLock || len(found.Packages) != maxPackages || len(found.Warnings) != 1 {
		t.Errorf("%s %d %q", found.Source, len(found.Packages), found.Warnings)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if found := readPHP(stopped, dir); len(found.Packages) != 0 || !slices.Contains(found.Warnings, "php: reading was stopped, the list is incomplete") {
		t.Errorf("stopped: %q", found.Warnings)
	}
}

func FuzzPHPInstalled(f *testing.F) {
	f.Add([]byte(`{"packages":[{"name":"a/b","version":"v1"}],"dev-package-names":["a/b"]}`))
	f.Add([]byte(`[{"name":"a/b","version":"1","dist":{"type":"path"}}]`))
	f.Fuzz(func(t *testing.T, content []byte) {
		_ = parseInstalled(t.Context(), content, newPackageSet(ecosystemPackagist))
	})
}

func FuzzPHPLock(f *testing.F) {
	f.Add([]byte(lockOne))
	f.Fuzz(func(t *testing.T, content []byte) {
		_ = parseComposerLock(t.Context(), content, newPackageSet(ecosystemPackagist))
	})
}

func TestVendorLinkOutside(t *testing.T) {
	dir := testFolder(t, map[string]string{"vendor/composer/installed.json": `[]`})
	if err := os.Symlink(t.TempDir(), filepath.Join(dir.Name(), "vendor/acme")); err != nil {
		t.Fatal(err)
	}
	if found := readPHP(t.Context(), dir); len(found.Warnings) != 1 {
		t.Errorf("%+v", found)
	}
}
