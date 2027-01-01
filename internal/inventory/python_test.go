package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const site = "lib/python3.12/site-packages/"

func metadata(name, version string) string {
	return "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n\nName: body\nVersion: 9\n"
}

func TestReadPythonSources(t *testing.T) {
	poetry := `[[package]]
name = "Django"
version = "4.2"
category = "main"
files = [
    {file = "a.whl", hash = "x"},
]
[[package]]
name = "pytest"
version = "8.0"
groups = ["dev"]
[[package]]
name = "old"
version = "1"
category = "dev"
[[package]]
name = "mine"
version = "0"
[package.source]
type = "directory"
url = "../mine"
`
	uv := `version = 1
[[package]]
name = "me"
version = "0.1"
source = { editable = "." }
dependencies = [{ name = "requests" }]
[[package]]
name = "ws"
version = "0.1"
source = { virtual = "." }
[[package]]
name = "Requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
`
	requirements := "\ufeff# comment \\\nDjango==4.2 # why\r\nuvicorn[standard] == 0.30.1 ; python_version > \"3\"\n" +
		"zope.interface===6.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\nidna\\\n==3.7\n" +
		"flask>=2\nsix==1.*\ngit+https://example.com/x.git\n-r other.txt\n-e .\n./local\n--index-url https://example.com\n"
	cases := []struct {
		name     string
		files    map[string]string
		source   string
		want     string
		warnings []string
	}{
		{"venv wins", map[string]string{
			"venv/pyvenv.cfg": "", "venv/" + site + "Pip-24.dist-info/METADATA": metadata("pip", "24.0"),
			"venv/" + site + "old.egg-info/PKG-INFO":  metadata("Old_Egg", "1.0"),
			"venv/" + site + "bad.dist-info/METADATA": "nothing", "poetry.lock": poetry,
		}, model.SourceInstalled, "old-egg@1.0 pip@24.0", []string{"python: 1 installed packages have unreadable metadata"}},
		{".venv", map[string]string{".venv/pyvenv.cfg": "", ".venv/" + site + "a.dist-info/METADATA": metadata("a", "1")},
			model.SourceInstalled, "a@1", nil},
		{"env without pyvenv.cfg", map[string]string{"env/" + site + "a.dist-info/METADATA": metadata("a", "1"), "uv.lock": uv},
			model.SourceLock, "requests@2.31.0", nil},
		{"poetry before uv", map[string]string{"poetry.lock": poetry, "uv.lock": uv},
			model.SourceLock, "django@4.2 old@1* pytest@8.0*", nil},
		{"broken poetry", map[string]string{"poetry.lock": "hunter2 = [", "uv.lock": uv},
			model.SourceLock, "requests@2.31.0", []string{"python: poetry.lock could not be read"}},
		{"venv with nothing but tools", map[string]string{"venv/pyvenv.cfg": "", "venv/" + site + "pip.dist-info/METADATA": metadata("pip", "24.0"), "poetry.lock": poetry},
			model.SourceLock, "django@4.2 old@1* pytest@8.0*", []string{"python: the environment in the project has no packages except its own tools"}},
		{"only tools at all", map[string]string{"venv/pyvenv.cfg": "", "venv/" + site + "pip.dist-info/METADATA": metadata("pip", "24.0")},
			model.SourceInstalled, "pip@24.0", []string{"python: the environment in the project has no packages except its own tools"}},
		{"locks without packages", map[string]string{"poetry.lock": "package = []\n\n[metadata]\nlock-version = \"2.0\"\n"}, model.SourceLock, "", nil},
		{"the lock is empty, the pins are not", map[string]string{"uv.lock": "version = 1\n[[package]]\nname = \"ws\"\nversion = \"0.1\"\nsource = { virtual = \".\" }\n",
			"requirements.txt": "django==4.2\n"}, model.SourceLock, "django@4.2", nil},
		{"eggs", map[string]string{"venv/pyvenv.cfg": "", "venv/" + site + "a.dist-info/METADATA": metadata("a", "1"),
			"venv/" + site + "Old-1.0-py3.8.egg/EGG-INFO/PKG-INFO": metadata("Old", "1.0"), "venv/" + site + "Zipped-1.0-py3.8.egg": "PK"},
			model.SourceInstalled, "a@1 old@1.0", []string{"python: 1 installed packages have unreadable metadata"}},
		{"requirements", map[string]string{"requirements.txt": requirements},
			model.SourceLock, "django@4.2 idna@3.7 uvicorn@0.30.1 zope-interface@6.0", []string{
				"python: other files named in requirements.txt are not read",
				"python: 3 packages without an exact version in requirements.txt",
			}},
		{"nested TOML", map[string]string{"poetry.lock": "a=" + strings.Repeat("[", 4_000_000), "uv.lock": "a=" + strings.Repeat("{a=", 10_000),
			"requirements.txt": "flask\n"}, model.SourceNone, "", []string{
			"python: poetry.lock could not be read", "python: uv.lock could not be read",
			"python: 1 packages without an exact version in requirements.txt",
			"python: versions are unknown, there is no environment, lock file or pinned requirements.txt",
		}},
		{"hostile names", map[string]string{"requirements.txt": "<b>==1\n../x==1\na\xff==1\nok==1<b>\n-x\n"},
			model.SourceNone, "", []string{
				"python: 3 packages without an exact version in requirements.txt",
				"python: versions are unknown, there is no environment, lock file or pinned requirements.txt",
			}},
		{"marker only", map[string]string{"Pipfile.lock": "{}"}, model.SourceNone, "", []string{
			"python: versions are unknown, there is no environment, lock file or pinned requirements.txt"}},
	}
	for _, c := range cases {
		found := readPython(t.Context(), testFolder(t, c.files))
		if found == nil || found.Source != c.source || show(found) != c.want || !slices.Equal(found.Warnings, c.warnings) {
			t.Errorf("%s: %+v", c.name, found)
		}
	}
	if found := readPython(t.Context(), testFolder(t, map[string]string{"composer.json": "{}"})); found != nil {
		t.Errorf("not Python: %+v", found)
	}
}

func TestReadPythonEnv(t *testing.T) {
	env := testFolder(t, map[string]string{
		site + "a.dist-info/METADATA":                       metadata("a", "1") + strings.Repeat("x", 2*maxMetadataHead),
		"lib/python3.11/site-packages/b.dist-info/METADATA": metadata("b", "2"),
		"lib/python2.7/site-packages/c.dist-info/METADATA":  metadata("c", "3"),
	})
	if err := os.Symlink("lib", filepath.Join(env.Name(), "lib64")); err != nil {
		t.Fatal(err)
	}
	newest := time.Now().Add(time.Hour).Truncate(time.Second)
	if err := os.Chtimes(filepath.Join(env.Name(), "lib/python3.11/site-packages"), newest, newest); err != nil {
		t.Fatal(err)
	}
	found := ReadPythonEnv(t.Context(), env)
	if show(found) != "a@1 b@2" || found.Source != model.SourceInstalled || !found.ManifestAt.Equal(newest) || len(found.Warnings) != 0 {
		t.Errorf("%+v", found)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if found := ReadPythonEnv(stopped, env); len(found.Packages) != 0 || !slices.Contains(found.Warnings, stoppedPython) {
		t.Errorf("stopped: %+v", found)
	}
	if found := ReadPythonEnv(t.Context(), testFolder(t, map[string]string{"lib/x": ""})); found != nil {
		t.Errorf("no environment: %+v", found)
	}
	// /usr/lib/python3/dist-packages belongs to the OS.
	system := testFolder(t, map[string]string{"lib/python3/dist-packages/a.dist-info/METADATA": metadata("a", "1")})
	if found := ReadPythonEnv(t.Context(), system); found != nil {
		t.Errorf("dist-packages: %+v", found)
	}
}

func TestReadPythonTooManyPackages(t *testing.T) {
	var list strings.Builder
	for i := range maxPackages + 5 {
		fmt.Fprintf(&list, "a==%d\n", i)
	}
	found := readPython(t.Context(), testFolder(t, map[string]string{"requirements.txt": list.String()}))
	if len(found.Packages) != maxPackages || len(found.Warnings) != 1 {
		t.Errorf("%d %q", len(found.Packages), found.Warnings)
	}
}

func FuzzPythonLock(f *testing.F) {
	f.Add([]byte("[[package]]\nname=\"a\"\nversion=\"1\"\nsource={editable=\".\"}\n"))
	f.Fuzz(func(t *testing.T, content []byte) {
		_ = parsePythonLock(t.Context(), content, newPackageSet(ecosystemPyPI))
	})
}

func FuzzPythonRequirements(f *testing.F) {
	f.Add([]byte("a[x]==1 ; y \\\n --hash=z\n-r b\n"))
	f.Fuzz(func(t *testing.T, content []byte) {
		parseRequirements(t.Context(), content, newPackageSet(ecosystemPyPI))
	})
}

func FuzzPythonMetadata(f *testing.F) {
	f.Add([]byte(metadata("a", "1")))
	f.Fuzz(func(t *testing.T, content []byte) {
		readMetadata(testFolder(t, map[string]string{"METADATA": string(content)}), "METADATA")
	})
}

func TestNormalizeLongName(t *testing.T) {
	long := strings.Repeat("a_", maxNameLength)
	if got := normalizeName(long); got != long {
		t.Error("a name that is refused anyway was rewritten")
	}
}
