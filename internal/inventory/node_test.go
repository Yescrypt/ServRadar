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
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// listed writes the packages as "name@version", with "!" for development.
func listed(packages []model.Package) string {
	var all []string
	for _, p := range packages {
		text := p.Name + "@" + p.Version
		if p.Dev {
			text += "!"
		}
		all = append(all, text)
	}
	return strings.Join(all, " ")
}

func checkNode(t *testing.T, dir *os.Root, source, packages string, warnings ...string) {
	t.Helper()
	done := make(chan *Found, 1)
	go func() { done <- readNode(context.Background(), dir) }()
	var found *Found
	select {
	case found = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the reader hangs")
	}
	if found == nil {
		t.Fatal("not a project")
	}
	if found.Source != source || listed(found.Packages) != packages {
		t.Errorf("source %q, packages %q; want %q, %q", found.Source, listed(found.Packages), source, packages)
	}
	all := slices.Concat(found.Warnings, found.Notes)
	got := strings.Join(all, "\n")
	if len(all) != len(warnings) {
		t.Errorf("warnings %q, want %q", all, warnings)
	}
	// Notes are for a complete list. Everything else must stay a warning.
	for _, text := range all {
		harmless := strings.Contains(text, "not from the npm registry") || strings.Contains(text, "npm's own list") || strings.Contains(text, "not from pnpm")
		if slices.Contains(found.Notes, text) != harmless {
			t.Errorf("%q: note %v, want %v", text, !harmless, harmless)
		}
	}
	for _, want := range warnings {
		if !strings.Contains(got, want) {
			t.Errorf("warnings %q lack %q", got, want)
		}
	}
	if (source != model.SourceNone) == found.ManifestAt.IsZero() {
		t.Errorf("ManifestAt %v for %q", found.ManifestAt, source)
	}
}

const lockV3 = `{"name":"app","lockfileVersion":3,"requires":true,"packages":{
 "":{"name":"app","version":"9.9.9","dependencies":{"a":"1"}},
 "node_modules/a":{"version":"1.0.0","engines":{"node":">=1"}},
 "node_modules/@s/b":{"version":"2.0.0","dev":true},
 "node_modules/a/node_modules/c":{"version":"3.0.0"},
 "node_modules/foo":{"name":"bar","version":"4.0.0"},
 "node_modules/linked":{"resolved":"packages/linked","link":true},
 "packages/linked":{"version":"1.0.0"},
 "packages/linked/node_modules/d":{"version":"5.0.0"},
 "node_modules/local":{"version":"file:../local"},
 "node_modules/g":{"version":"git+ssh://git@github.com/x/y.git"}}}`

const lockV3Packages = "@s/b@2.0.0! a@1.0.0 bar@4.0.0 c@3.0.0 d@5.0.0"

func TestNodeLockFiles(t *testing.T) {
	cases := map[string]struct {
		file, content, want string
		outside             int // from git or a web address
	}{
		"npm v3": {"package-lock.json", lockV3, lockV3Packages, 1},
		"npm v2": {"package-lock.json", `{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}},
			"dependencies":{"old":{"version":"1.0.0"}}}`, "a@1.0.0", 0},
		"npm v1": {"package-lock.json", `{"name":"app","lockfileVersion":1,"dependencies":{
			"a":{"version":"1.0.0","requires":{"x":"1"},"dependencies":{"@s/b":{"version":"2.0.0","dev":true}}},
			"foo":{"version":"npm:@s/bar@4.0.0"},"l":{"version":"file:x"},
			"g":{"version":"github:x/y#1","from":"x/y"}}}`, "@s/b@2.0.0! @s/bar@4.0.0 a@1.0.0", 1},
		"yarn classic": {"yarn.lock", "# yarn lockfile v1\r\n\n\"@s/b@^2.0.0\", \"@s/b@^2.1\":\n  version \"2.1.0\"\n  resolved \"https://x\"\n  dependencies:\n    version \"0.0.1\"\n\n" +
			"a@1.x:\n  version \"1.0.0\"\n\"foo@npm:bar@^4\":\n  version \"4.0.0\"\n\"l@file:./l\":\n  version \"1.0.0\"\n\"g@git+https://x/y\":\n  version \"1.0.0\"\n\"h@x/y\":\n  version \"1.0.0\"\n",
			"@s/b@2.1.0 a@1.0.0 bar@4.0.0", 2},
		"yarn berry": {"yarn.lock", "__metadata:\n  version: 8\n\n\"@s/b@npm:^2.0.0\":\n  version: 2.1.0\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n\n" +
			"\"foo@npm:@s/bar@^4\":\n  version: 4.0.0\n\n\"p@patch:p@npm%3A1.0.0#x\":\n  version: 1.0.0\n",
			"@s/b@2.1.0 @s/bar@4.0.0", 0},
		"pnpm v5": {"pnpm-lock.yaml", "lockfileVersion: 5.4\n\ndependencies:\n  zz: 1.0.0\n\npackages:\n\n  /a/1.0.0:\n    resolution: {integrity: x}\n    dev: false\n\n" +
			"  /@s/b/2.0.0_a@1.0.0:\n    dev: true\n\n  github.com/x/y/abc:\n    name: y\n    version: 1.0.0\n", "@s/b@2.0.0! a@1.0.0", 1},
		"pnpm v6": {"pnpm-lock.yaml", "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    dev: true\n  /@s/b@2.0.0(a@1.0.0):\n    dev: false\n  file:x:\n    name: x\n", "@s/b@2.0.0 a@1.0.0!", 0},
		"pnpm v9": {"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@s/b@2.0.0':\n    resolution: {integrity: x}\n  a@1.0.0: {}\n  x@https://codeload.github.com/x/y:\n    version: 1.0.0\n\nsnapshots:\n  zz@1.0.0: {}\n", "@s/b@2.0.0 a@1.0.0", 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			warnings := []string{}
			if c.outside > 0 {
				warnings = append(warnings, fmt.Sprintf("node: %d packages are not from the npm registry", c.outside))
			}
			checkNode(t, testFolder(t, map[string]string{"package.json": "{}", c.file: c.content}), model.SourceLock, c.want, warnings...)
		})
	}
}

func TestNodeInstalled(t *testing.T) {
	t.Run("hidden lock file comes first", func(t *testing.T) {
		checkNode(t, testFolder(t, map[string]string{
			"package.json": "{}", "node_modules/.package-lock.json": lockV3,
			"node_modules/.pnpm/x@1.0.0/f": "", "package-lock.json": `{"lockfileVersion":3,"packages":{}}`,
		}), model.SourceInstalled, lockV3Packages, "1 packages are not from the npm registry")
	})
	t.Run("pnpm folders", func(t *testing.T) {
		files := map[string]string{"node_modules/.pnpm/lock.yaml": "", "node_modules/y/package.json": `{"name":"y","version":"1.0.0"}`}
		for _, name := range []string{"next@15.0.0_react@19.0.0", "@babel+core@7.0.0(@types+x@1.0.0)", "string_decoder@1.1.1",
			"node_modules", "file+packages+a", "a@file+packages+a", "github.com+x+y+abc", "r@https+++codeload.github.com+x"} {
			files["node_modules/.pnpm/"+name+"/f"] = ""
		}
		checkNode(t, testFolder(t, files), model.SourceInstalled, "@babel/core@7.0.0 next@15.0.0 string_decoder@1.1.1 y@1.0.0",
			"not from pnpm", "2 packages are not from the npm registry")
	})
	t.Run("package.json files", func(t *testing.T) {
		dir := testFolder(t, map[string]string{ // no package.json of the project itself
			"node_modules/a/package.json":                      `{"name":"a","version":"1.0.0"}`,
			"node_modules/a/node_modules/c/package.json":       `{"name":"c","version":"3.0.0"}`,
			"node_modules/@s/b/package.json":                   `{"name":"@s/b","version":"2.0.0"}`,
			"node_modules/@s/b/node_modules/@t/d/package.json": `{"name":"@t/d","version":"4.0.0"}`,
			"node_modules/.bin/x/package.json":                 `{"name":"hidden","version":"1.0.0"}`,
			"node_modules/broken/package.json":                 `{`,
			"node_modules/big/package.json":                    strings.Repeat(" ", maxManifestSize+1),
			"store/e/package.json":                             `{"name":"e","version":"5.0.0"}`,
			"package-lock.json":                                lockV3,
		})
		in := func(name string) string { return filepath.Join(dir.Name(), "node_modules", name) }
		for link, target := range map[string]string{"e": "../store/e", "loop": ".", "a/node_modules/up": "../..", "out": "../.."} {
			if err := os.Symlink(target, in(link)); err != nil {
				t.Fatal(err)
			}
		}
		checkNode(t, dir, model.SourceInstalled, "@s/b@2.0.0 @t/d@4.0.0 a@1.0.0 c@3.0.0 e@5.0.0", "could not be read")
	})
	t.Run("too deep", func(t *testing.T) {
		deep := "node_modules/a" + strings.Repeat("/node_modules/a", maxModuleDepth)
		checkNode(t, testFolder(t, map[string]string{
			deep + "/package.json":        `{"name":"deep","version":"1.0.0"}`,
			"node_modules/b/package.json": `{"name":"b","version":"1.0.0"}`,
		}), model.SourceInstalled, "b@1.0.0", "too deep")
	})
}

// An install script can leave a list that hides what is really there.
func TestNodeModuleMarker(t *testing.T) {
	const marker = `{"type": "commonjs"}`
	if found := readNode(t.Context(), testFolder(t, map[string]string{"package.json": marker})); found != nil {
		t.Errorf("a folder of a build is a project: %+v", found)
	}
	// Anything that can hold packages must not disappear silently.
	for name, files := range map[string]map[string]string{
		"more fields":  {"package.json": `{"type":"module","dependencies":{"next":"1"}}`},
		"no type":      {"package.json": "{}"},
		"broken":       {"package.json": `{"type":`},
		"huge":         {"package.json": `{"type":"module","x":"` + strings.Repeat("a", maxManifestSize) + `"}`},
		"broken lock":  {"package.json": marker, "yarn.lock": "x"},
		"node_modules": {"package.json": marker, "node_modules/next/package.json": `{"name":"next","version":"15.0.4"}`},
	} {
		if readNode(t.Context(), testFolder(t, files)) == nil {
			t.Errorf("%s: not a project", name)
		}
	}
	// A link whose target is missing or outside is strange, so it is told.
	dir := testFolder(t, map[string]string{"package.json": marker})
	if err := os.Symlink("/nowhere", filepath.Join(dir.Name(), "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if readNode(t.Context(), dir) == nil {
		t.Error("a linked lock file: not a project")
	}
}

func TestYarnLockWithoutContent(t *testing.T) {
	const pnpm = "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {}\n"
	for _, yarn := range []string{"", "\n\n", "# nothing\n"} {
		found := readNode(t.Context(), testFolder(t, map[string]string{"package.json": `{"name":"x"}`, "yarn.lock": yarn, "pnpm-lock.yaml": pnpm}))
		if len(found.Packages) != 1 || len(found.Warnings) == 0 {
			t.Errorf("%q hides the other lock file: %+v", yarn, found)
		}
	}
	found := readNode(t.Context(), testFolder(t, map[string]string{"package.json": `{"name":"x"}`, "yarn.lock": "# yarn lockfile v1\n\n\n"}))
	if found.Source != model.SourceLock || len(found.Warnings) != 0 {
		t.Errorf("a project without packages: %+v", found)
	}
}

func TestNodeWrongList(t *testing.T) {
	const differs = "does not match npm's own list"
	const one = `{"packages":{"node_modules/a":{"version":"1.0.0"}}}`
	cases := map[string]struct {
		list, want string
		warnings   []string
	}{
		"empty":         {`{"lockfileVersion":3,"packages":{}}`, "@s/b@2.0.0 a@1.0.0", []string{differs}},
		"one missing":   {one, "@s/b@2.0.0 a@1.0.0", []string{differs}},
		"wrong version": {`{"packages":{"node_modules/a":{"version":"9.0.0"},"node_modules/@s/b":{"version":"2.0.0"}}}`, "@s/b@2.0.0 a@1.0.0", []string{differs}},
		"right":         {`{"packages":{"node_modules/a":{"version":"1.0.0","dev":true},"node_modules/@s/b":{"version":"2.0.0"}}}`, "@s/b@2.0.0 a@1.0.0!", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			checkNode(t, testFolder(t, map[string]string{"package.json": "{}", "node_modules/.package-lock.json": c.list,
				"node_modules/a/package.json":    `{"name":"a","version":"1.0.0"}`,
				"node_modules/@s/b/package.json": `{"name":"@s/b","version":"2.0.0"}`,
				"node_modules/notes/readme":      "not a package"}), model.SourceInstalled, c.want, c.warnings...)
		})
	}
	t.Run("link that is not listed", func(t *testing.T) {
		dir := testFolder(t, map[string]string{"package.json": "{}", "node_modules/.package-lock.json": `{"packages":{"node_modules/ws":{"link":true}}}`,
			"ws/package.json": `{"name":"ws","version":"1.0.0"}`, "node_modules/.pnpm/a@1.0.0/f": ""})
		link := func(target, name string) {
			if err := os.Symlink(target, filepath.Join(dir.Name(), "node_modules", name)); err != nil {
				t.Fatal(err)
			}
		}
		link("../ws", "ws")
		checkNode(t, dir, model.SourceInstalled, "")
		link(".pnpm/a@1.0.0", "a")
		checkNode(t, dir, model.SourceInstalled, "a@1.0.0", differs)
	})
	t.Run("links to a big folder", func(t *testing.T) {
		files := map[string]string{"package.json": "{}", "node_modules/.package-lock.json": `{"lockfileVersion":3}`}
		for i := range 1000 {
			files[fmt.Sprintf("node_modules/big/%d", i)] = ""
		}
		dir := testFolder(t, files)
		for i := range 200 {
			if err := os.Symlink("big", filepath.Join(dir.Name(), "node_modules", fmt.Sprintf("@a%d", i))); err != nil {
				t.Fatal(err)
			}
		}
		scan := &nodeScan{ctx: t.Context(), dir: dir, set: newPackageSet(ecosystemNPM), listed: map[string]string{}}
		if _, err := scan.installedList(); err != errNoSource || len(scan.notes) != 1 || len(scan.warnings) != 0 {
			t.Errorf("%v %q %q", err, scan.notes, scan.warnings)
		}
	})
	t.Run("a list of empty entries", func(t *testing.T) {
		var list strings.Builder
		for i := range maxPackages + 100 {
			fmt.Fprintf(&list, `"node_modules/%d":{},`, i)
		}
		scan := &nodeScan{ctx: t.Context(), set: newPackageSet(ecosystemNPM), listed: map[string]string{}}
		if err := parsePackageLock(scan, []byte(`{"packages":{`+list.String()+`"":{}}}`)); err != nil || len(scan.listed) != maxPackages {
			t.Errorf("%v, %d entries", err, len(scan.listed))
		}
	})
	t.Run("empty and no folders", func(t *testing.T) {
		checkNode(t, testFolder(t, map[string]string{"package.json": "{}", "node_modules/.package-lock.json": `{"packages":{}}`,
			"package-lock.json": one}), model.SourceLock, "a@1.0.0")
	})
}

func TestNodeFallbacks(t *testing.T) {
	const unknown = "versions are unknown"
	const good = `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`
	t.Run("not node", func(t *testing.T) {
		if found := readNode(t.Context(), testFolder(t, map[string]string{"yarn.lock": ""})); found != nil {
			t.Errorf("%+v", found)
		}
	})
	t.Run("nothing", func(t *testing.T) {
		checkNode(t, testFolder(t, map[string]string{"package.json": "{}"}), model.SourceNone, "", unknown)
	})
	t.Run("broken falls to the next", func(t *testing.T) {
		checkNode(t, testFolder(t, map[string]string{
			"package.json": "{}", "node_modules/.package-lock.json": good[:len(good)-4], "package-lock.json": "secret",
			"yarn.lock": "a@1:\n  version \"1.0.0\"\n",
		}), model.SourceLock, "a@1.0.0", "node: node_modules/.package-lock.json could not be read", "node: package-lock.json could not be read")
	})
	t.Run("all broken", func(t *testing.T) {
		checkNode(t, testFolder(t, map[string]string{
			"package.json": "{}", "package-lock.json": "{}", "yarn.lock": "\x00\x01", "pnpm-lock.yaml": "a: 1\n",
		}), model.SourceNone, "", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", unknown)
	})
	t.Run("10 000 nested levels", func(t *testing.T) {
		deep := strings.Repeat(`{"a":`, 10_000) + "1" + strings.Repeat("}", 10_000)
		v1 := `{"lockfileVersion":1,"dependencies":` + strings.Repeat(`{"a":{"version":"1.0.0","dependencies":`, 10_000) +
			"{}" + strings.Repeat("}}", 10_000) + "}"
		for _, content := range []string{v1, `{"x":` + deep + `}`, `{"packages":{"node_modules/a":{"x":` + deep + `}}}`} {
			checkNode(t, testFolder(t, map[string]string{"package.json": "{}", "package-lock.json": content}),
				model.SourceNone, "", "package-lock.json", unknown)
		}
	})
	t.Run("hostile names", func(t *testing.T) {
		checkNode(t, testFolder(t, map[string]string{"package.json": "{}", "package-lock.json": `{"packages":{
			"node_modules/<b>":{"version":"1.0.0"},"node_modules/a\nb":{"version":"1.0.0"},
			"node_modules/../x":{"version":"1.0.0"},"node_modules/q":{"name":"../etc","version":"1.0.0"},
			"node_modules/v":{"version":"1 <b>"},"node_modules/u` + "\xff" + `":{"version":"1.0.0"},
			"node_modules/ok":{"version":"1.0.0"}}}`}), model.SourceLock, "ok@1.0.0", "skipped 6 packages")
	})
	t.Run("too many", func(t *testing.T) {
		var yarn, pnpm, npm strings.Builder
		pnpm.WriteString("lockfileVersion: '9.0'\npackages:\n")
		npm.WriteString(`{"packages":{`)
		for i := range maxPackages + 10 {
			fmt.Fprintf(&yarn, "a@%d:\n  version \"1.0.%d\"\n", i, i)
			fmt.Fprintf(&pnpm, "  a@1.0.%d:\n", i)
			fmt.Fprintf(&npm, `"node_modules/a%d":{"version":"1.0.0"},`, i)
		}
		npm.WriteString(`"":{}}}`)
		for file, content := range map[string]string{"yarn.lock": yarn.String(), "pnpm-lock.yaml": pnpm.String(), "package-lock.json": npm.String()} {
			found := readNode(t.Context(), testFolder(t, map[string]string{"package.json": "{}", file: content}))
			if len(found.Packages) != maxPackages || len(found.Warnings) != 1 {
				t.Errorf("%s: %d packages, %q", file, len(found.Packages), found.Warnings)
			}
		}
	})
	t.Run("stopped", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		found := readNode(ctx, testFolder(t, map[string]string{"package.json": "{}", "package-lock.json": good}))
		if found.Source != model.SourceNone || len(found.Warnings) != 1 || !strings.Contains(found.Warnings[0], "stopped") {
			t.Errorf("%+v", found)
		}
	})
}

func TestNodeDangerousFiles(t *testing.T) {
	const unknown = "versions are unknown"
	t.Run("link to /etc/passwd", func(t *testing.T) {
		dir := testFolder(t, map[string]string{"package.json": "{}"})
		if err := os.Symlink("/etc/passwd", filepath.Join(dir.Name(), "package-lock.json")); err != nil {
			t.Fatal(err)
		}
		checkNode(t, dir, model.SourceNone, "", "package-lock.json could not be read", unknown)
	})
	t.Run("node_modules outside", func(t *testing.T) {
		outside := testFolder(t, map[string]string{"a/package.json": `{"name":"a","version":"1.0.0"}`})
		dir := testFolder(t, map[string]string{"package.json": "{}"})
		if err := os.Symlink(outside.Name(), filepath.Join(dir.Name(), "node_modules")); err != nil {
			t.Fatal(err)
		}
		checkNode(t, dir, model.SourceNone, "", "node_modules could not be read", unknown)
	})
	t.Run("FIFO", func(t *testing.T) {
		dir := testFolder(t, map[string]string{"package.json": "{}"})
		if err := syscall.Mkfifo(filepath.Join(dir.Name(), "yarn.lock"), 0o644); err != nil {
			t.Fatal(err)
		}
		checkNode(t, dir, model.SourceNone, "", "yarn.lock could not be read", unknown)
	})
}

// fuzzLock checks that a parser never panics and lets only clean names through.
func fuzzLock(f *testing.F, parse func(*nodeScan, []byte) error, seeds ...string) {
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		s := &nodeScan{ctx: context.Background(), set: newPackageSet(ecosystemNPM)}
		_ = parse(s, content) // an error is a normal answer
		for key := range s.set.packages {
			if strings.ContainsAny(key.name+key.version, "<> \n\r") {
				t.Errorf("%q", key)
			}
		}
	})
}

func FuzzNodePackageLock(f *testing.F) {
	fuzzLock(f, parsePackageLock, lockV3, `{"dependencies":{"a":{"version":"npm:b@1","dependencies":{}}}}`)
}

func FuzzNodeYarnLock(f *testing.F) {
	fuzzLock(f, parseYarnLock, "\"a@npm:b@^1\", c@2:\n  version \"1.0.0\"\n", "\"@\":\n  version:\n")
}

func FuzzNodePnpmLock(f *testing.F) {
	fuzzLock(f, parsePnpmLock, "lockfileVersion: 5.4\npackages:\n  /a/1.0.0:\n    dev: true\n", "lockfileVersion: '9.0'\npackages:\n  '@s/a@1(b@2)':\n")
}

func FuzzNodePnpmFolder(f *testing.F) {
	f.Add("@a+b@1.0.0_c@2")
	f.Add("@")
	f.Fuzz(func(t *testing.T, entry string) { splitPnpmFolder(entry) })
}

// What was not compared may hide a package.
func TestNodeSlowDisk(t *testing.T) {
	old := maxCompareTime
	t.Cleanup(func() { maxCompareTime = old })
	maxCompareTime = -1
	dir := testFolder(t, map[string]string{"node_modules/.package-lock.json": `{"packages":{"node_modules/a":{"version":"1.0.0"}}}`,
		"node_modules/a/package.json": `{"name":"a","version":"1.0.0"}`, "node_modules/@s/b/package.json": `{"name":"@s/b","version":"1.0.0"}`})
	found := readNode(t.Context(), dir)
	if !found.Incomplete() || len(found.Warnings) != 1 || !strings.Contains(found.Warnings[0], "reading is slow") {
		t.Errorf("%+v", found)
	}
}

// A text of 50 MB takes more memory to decode than the collector may use.
func TestHugeJSONText(t *testing.T) {
	huge := strings.Repeat("\xff", maxJSONText+1)
	for name, content := range map[string]string{
		"value":   `{"a":"` + huge + `"}`,
		"escaped": `{"a":"` + strings.Repeat(`\"`, maxJSONText) + `"}`,
		"cut off": `{"a":"b`,
	} {
		if _, err := jsonDecoder([]byte(content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := jsonDecoder([]byte(`{"a\\":"b","c":"` + huge[:1000] + `"}`)); err != nil {
		t.Error(err)
	}
	dir := testFolder(t, map[string]string{"package.json": `{"name":"x"}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"` + huge + `"}}}`})
	if found := readNode(t.Context(), dir); len(found.Warnings) == 0 || len(found.Packages) != 0 {
		t.Errorf("no warning: %+v", found.Warnings)
	}
}
