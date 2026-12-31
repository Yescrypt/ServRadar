package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T, system, file string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("../../testdata/system", system, file))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// writeFile puts a file below root and gives it the age.
func writeFile(t *testing.T, root, name, content string, age time.Duration) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// fakeMachine answers with the text of the program name, "apt-cache names" for
// apt-cache with names. A program that is not listed fails.
func fakeMachine(t *testing.T, osRelease string, outputs map[string]string) machine {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", osRelease, 0)
	return machine{root: root, now: time.Now, run: func(_ context.Context, program string, args ...string) ([]byte, error) {
		name := filepath.Base(program)
		if name == "apt-cache" && len(args) > 1 {
			name += " names"
		}
		output, found := outputs[name]
		if !found {
			return nil, errors.New("no such program")
		}
		return []byte(output), nil
	}}
}

func TestReadSystem(t *testing.T) {
	for _, test := range []struct{ name, id, version string }{
		{"ubuntu-22.04", "ubuntu", "22.04"}, {"ubuntu-24.04", "ubuntu", "24.04"}, {"debian-13", "debian", "13"},
	} {
		m := fakeMachine(t, sample(t, test.name, "os-release"), map[string]string{"dpkg-query": sample(t, test.name, "dpkg-query.txt")})
		system, err := m.readSystem(context.Background())
		if err != nil {
			t.Fatal(test.name, err)
		}
		if system.ID != test.id || system.Version != test.version || len(system.Installed) < 100 {
			t.Errorf("%s: %s %s, %d packages", test.name, system.ID, system.Version, len(system.Installed))
		}
	}
}

func TestReadSystemRefuses(t *testing.T) {
	for _, release := range []string{"ID=alpine\nVERSION_ID=3.20\n", "ID=debian\n", "ID=ubuntu\nVERSION_ID=\"24.04; rm\"\n", ""} {
		m := fakeMachine(t, release, nil)
		if _, err := m.readSystem(context.Background()); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%q: %v", release, err)
		}
	}
	for _, output := range []string{"", "a\t1\ta\t1\tinstalled", "a\t1\n", "a\t1\ta\t1\tconfig-files\n"} {
		if _, err := parseInstalled(output); err == nil {
			t.Errorf("%q was accepted", output)
		}
	}
}

func TestRunProgram(t *testing.T) {
	if _, err := runProgram(context.Background(), "/usr/bin/head", "-c", "30000000", "/dev/zero"); err == nil {
		t.Error("output without limit")
	}
	output, err := runProgram(context.Background(), "/usr/bin/env")
	if err != nil || strings.Count(string(output), "\n") != 2 {
		t.Errorf("environment %q, %v", output, err)
	}
}
