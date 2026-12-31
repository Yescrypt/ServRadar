package inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testFolder creates a project folder with the given files.
func testFolder(t *testing.T, files map[string]string) *os.Root {
	t.Helper()
	path := t.TempDir()
	for name, content := range files {
		file := filepath.Join(path, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	return dir
}

func TestReadFileRefusesDangerousFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := testFolder(t, map[string]string{"good": "x", "big": "12345", "folder/file": "x"})
	in := func(name string) string { return filepath.Join(dir.Name(), name) }
	relative, err := filepath.Rel(dir.Name(), outside)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		os.Symlink(outside, in("absolute")), os.Symlink(relative, in("relative")),
		os.Symlink("good", in("inside")), os.Symlink("/dev/zero", in("device")),
		os.Symlink(filepath.Dir(outside), in("outfolder")), syscall.Mkfifo(in("fifo"), 0o644),
	); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]bool{
		"good": true, "inside": true, "big": false, "absolute": false, "relative": false, "device": false,
		"fifo": false, "folder": false, "outfolder/secret": false, "../secret": false, "none": false,
	} {
		done := make(chan error, 1)
		go func() {
			content, _, err := readFileUpTo(dir, name, 4)
			if err == nil && string(content) != "x" {
				err = fmt.Errorf("content %q", content)
			}
			done <- err
		}()
		select {
		case err := <-done:
			if (err == nil) != want {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s blocks the reader", name)
		}
	}
	if _, err := listFolder(dir, "outfolder", 10); err == nil {
		t.Error("a folder outside was listed")
	}
	if names, err := listFolder(dir, ".", 3); !errors.Is(err, errTooMany) || len(names) != 3 {
		t.Errorf("limit of a folder: %v, %v", names, err)
	}
}

func TestPackageSet(t *testing.T) {
	cases := []struct {
		ecosystem, name, version string
		want                     bool
	}{
		{ecosystemNPM, "@babel/core", "7.0.0-beta.1+build", true},
		{ecosystemNPM, "JSONStream", "1.3.5", true},
		{ecosystemNPM, "<b>x</b>", "1.0.0", false},
		{ecosystemNPM, "a\nb", "1.0.0", false},
		{ecosystemNPM, "a\n", "1.0.0", false},
		{ecosystemNPM, "../../etc", "1.0.0", false},
		{ecosystemNPM, "..", "1.0.0", false},
		{ecosystemNPM, "a/b", "1.0.0", false},
		{ecosystemNPM, "a\xff", "1.0.0", false},
		{ecosystemNPM, "", "1.0.0", false},
		{ecosystemNPM, "a", "", false},
		{ecosystemNPM, "a", "1.0 && id", false},
		{ecosystemNPM, "a", "file:../b", false},
		{ecosystemNPM, strings.Repeat("a", 215), "1.0.0", false},
		{ecosystemPackagist, "laravel/framework", "dev-feature/login", true},
		{ecosystemPackagist, "framework", "1.0", false},
		{ecosystemPyPI, "zope-interface", "1!2.0.post1", true},
		{ecosystemPyPI, "Zope.Interface", "2.0", false}, // the reader must normalize first
	}
	for _, c := range cases {
		set := newPackageSet(c.ecosystem)
		set.add(c.name, c.version, false)
		found := set.found("x", "lock", time.Time{})
		if (len(found.Packages) == 1) != c.want || (len(found.Warnings) == 0) != c.want {
			t.Errorf("%s %q %q: %+v", c.ecosystem, c.name, c.version, found)
		}
	}
}

func TestPackageSetMergesCopies(t *testing.T) {
	set := newPackageSet(ecosystemNPM)
	set.add("both", "1.0.0", true)
	set.add("both", "1.0.0", false)
	set.add("both", "1.0.0", true)
	set.add("onlydev", "2.0.0", true)
	set.add("onlydev", "2.0.0", true)
	got := set.found("node", "lock", time.Time{}).Packages
	if len(got) != 2 || got[0].Dev || !got[1].Dev {
		t.Errorf("got %+v", got)
	}
}

func TestPackageSetLimit(t *testing.T) {
	set := newPackageSet(ecosystemNPM)
	for i := range maxPackages {
		if !set.add("a", fmt.Sprint(i), false) {
			t.Fatalf("full after %d", i)
		}
	}
	if set.add("b", "1", false) || !set.add("a", "0", false) {
		t.Error("only new packages must be refused")
	}
	if found := set.found("node", "lock", time.Time{}); len(found.Packages) != maxPackages || len(found.Warnings) != 1 {
		t.Errorf("%d packages, warnings %q", len(found.Packages), found.Warnings)
	}
}

func TestReadAllSurvivesPanic(t *testing.T) {
	none := func(context.Context, *os.Root) *Found { return nil }
	broken := func(context.Context, *os.Root) *Found { panic("hunter2") }
	php := func(context.Context, *os.Root) *Found { return &Found{Stack: "php"} }
	got := readAll(t.Context(), nil, map[string]reader{"node": broken, "php": php, "python": none})
	if len(got) != 2 || got[0].Stack != "node" || len(got[0].Warnings) != 1 || got[1].Stack != "php" {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(got[0].Warnings[0], "hunter2") {
		t.Error("the panic value is in the warning")
	}
}

func TestUncomparable(t *testing.T) {
	for _, test := range []struct {
		ecosystem, version string
		want               bool
	}{
		{ecosystemPackagist, "dev-main", true},
		{ecosystemPackagist, "1.x-dev", true},
		{ecosystemPackagist, "1.2.3", false},
		{ecosystemNPM, "1.0.0-dev", false},
	} {
		if got := uncomparable(test.ecosystem, test.version); got != test.want {
			t.Errorf("uncomparable(%s, %s) = %v", test.ecosystem, test.version, got)
		}
	}
}

func TestManager(t *testing.T) {
	for _, test := range []struct {
		stack, want string
		files       []string
	}{
		{"node", "npm", []string{"package.json", "package-lock.json"}},
		{"node", "pnpm", []string{"pnpm-lock.yaml"}},
		{"node", "yarn", []string{"yarn.lock"}},
		{"node", "", []string{"yarn.lock", "package-lock.json"}},
		{"node", "", []string{"package.json"}},
		{"php", "composer", []string{"composer.json", "composer.lock"}},
		{"python", "pip", []string{"requirements.txt"}},
		{"python", "uv", []string{"uv.lock", "requirements.txt"}},
		{"python", "poetry", []string{"poetry.lock"}},
		{"python", "", []string{"Pipfile.lock", "requirements.txt"}},
	} {
		folder := t.TempDir()
		for _, name := range test.files {
			if err := os.WriteFile(filepath.Join(folder, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		dir, err := os.OpenRoot(folder)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		if got := managerOf(dir, test.stack); got != test.want {
			t.Errorf("%s %v: %q", test.stack, test.files, got)
		}
	}
}
