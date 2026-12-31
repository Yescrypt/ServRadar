package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// indirect lists the packages that are marked.
func indirect(found *Found) string {
	names := []string{}
	for _, p := range found.Packages {
		if p.Indirect {
			names = append(names, p.Name)
		}
	}
	return strings.Join(names, " ")
}

func TestIndirectNode(t *testing.T) {
	const lock = `{"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/@s/b":{"version":"1.0.0"},
		"node_modules/x":{"name":"real","version":"1.0.0"},"node_modules/deep":{"version":"1.0.0"}}}`
	const all = "@s/b a deep real"
	for name, c := range map[string]struct{ manifest, want string }{
		"all sections": {`{"dependencies":{"a":"^1"},"devDependencies":{"@s/b":"1"},"optionalDependencies":{"x":"npm:real@^1"},"peerDependencies":{"p":"*"}}`, "deep"},
		"alias":        {`{"dependencies":{"x":"npm:@s/b@1","y":"npm:real"}}`, "a deep"},
		"nothing":      {`{"name":"deep","scripts":{"a":"a"}}`, all},
		// From here on it is not certain.
		"workspaces":        {`{"dependencies":{"a":"1"},"workspaces":["apps/*"]}`, ""},
		"git":               {`{"dependencies":{"a":"1","g":"git+ssh://x/y"}}`, ""},
		"GitHub":            {`{"dependencies":{"g":"x/y"}}`, ""},
		"broken":            {`{"dependencies":{"a":"1"}`, ""},
		"more after it":     {`{} {}`, ""},
		"not an object":     {`[]`, ""},
		"wrong section":     {`{"dependencies":["a"]}`, ""},
		"wrong version":     {`{"dependencies":{"a":{"b":1}}}`, ""},
		"too large":         {`{"name":"` + strings.Repeat("x", maxManifestSize) + `"}`, ""},
		"deeply nested":     {`{"x":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + `}`, ""},
		"twice":             {`{"dependencies":{"a":"1"},"dependencies":{"deep":"1"}}`, "@s/b real"},
		"other upper case":  {`{"dependencies":{"a":"1"},"Dependencies":null}`, "@s/b deep real"},
		"hostile and valid": {`{"dependencies":{"":"npm:","\u0000":"npm:@","@":"npm:@@","a":""}}`, "@s/b deep real"},
	} {
		found := readNode(t.Context(), testFolder(t, map[string]string{"package.json": c.manifest, "package-lock.json": lock}))
		if got := indirect(found); got != c.want || len(found.Packages) != 4 || len(found.Warnings) != 0 {
			t.Errorf("%s: indirect %q, want %q, warnings %q", name, got, c.want, found.Warnings)
		}
	}
	pnpm := testFolder(t, map[string]string{"package.json": "{}", "package-lock.json": lock, "pnpm-workspace.yaml": ""})
	if got := indirect(readNode(t.Context(), pnpm)); got != "" {
		t.Errorf("pnpm workspace: %q", got)
	}
}

func TestIndirectDangerousManifest(t *testing.T) {
	for name, make := range map[string]func(string) error{
		"missing": func(string) error { return nil },
		"FIFO":    func(file string) error { return syscall.Mkfifo(file, 0o644) },
		"device":  func(file string) error { return os.Symlink("/dev/zero", file) },
		"outside": func(file string) error { return os.Symlink("/etc/passwd", file) },
		"folder":  func(file string) error { return os.Mkdir(file, 0o755) },
	} {
		dir := testFolder(t, map[string]string{"node_modules/a/package.json": `{"name":"a","version":"1.0.0"}`, "composer.lock": lockOne})
		for _, file := range []string{"package.json", "composer.json"} {
			if err := make(filepath.Join(dir.Name(), file)); err != nil {
				t.Fatal(err)
			}
		}
		for _, found := range []*Found{readNode(t.Context(), dir), readPHP(t.Context(), dir)} {
			if len(found.Packages) != 1 || indirect(found) != "" || len(found.Warnings) != 0 {
				t.Errorf("%s: %+v", name, found)
			}
		}
	}
}

func TestIndirectPHP(t *testing.T) {
	const lock = `{"packages":[{"name":"a/main","version":"1"},{"name":"a/deep","version":"1"}],"packages-dev":[{"name":"a/test","version":"1"}]}`
	for manifest, want := range map[string]string{
		`{"require":{"php":">=8","A/Main":"dev-feature/x"},"require-dev":{"a/test":"*"},"suggest":{"a/deep":"x"}}`: "a/deep",
		`{"require":[]}`: "",
		`{`:              "",
	} {
		found := readPHP(t.Context(), testFolder(t, map[string]string{"composer.json": manifest, "composer.lock": lock}))
		if got := indirect(found); got != want || len(found.Warnings) != 0 {
			t.Errorf("%s: indirect %q, warnings %q", manifest, got, found.Warnings)
		}
	}
	python := readPython(t.Context(), testFolder(t, map[string]string{"requirements.txt": "a==1\n", "package.json": "{}"}))
	if indirect(python) != "" {
		t.Error("nothing is known about Python")
	}
}
