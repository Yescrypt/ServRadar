package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
)

// installed is a server where setup has been run, with nft.
func installed(t *testing.T) (f *fake, removed *int) {
	t.Helper()
	f, removed = newFake(t), new(int)
	f.sys.CheckBlocking = func(context.Context) error { return nil }
	f.sys.RemoveBlocks = func(context.Context) error { *removed++; return nil }
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err, f.out.String())
	}
	put(t, filepath.Join(f.sys.Root, blocker.NFT), "")
	f.commands = nil
	return f, removed
}

func TestBlockingOn(t *testing.T) {
	f, _ := installed(t)
	if err := f.run("home\n203.0.113.5 2001:db8::1\nyes\n", Options{Blocking: "on"}); err != nil {
		t.Fatal(err, f.out.String())
	}
	f.want(t, "setup.blocking_pinned_bad")
	f.want(t, "setup.blocking_on")
	if got := f.read(t, pinnedFile); got != "203.0.113.5\n2001:db8::1\n" {
		t.Errorf("pinned: %q", got)
	}
	if info, err := os.Stat(f.path(pinnedFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", info, err)
	}
	want := "enable serverqalqon-blocker.socket serverqalqon-blocker.service"
	if !slices.Contains(f.commands, want) {
		t.Errorf("commands: %q", f.commands)
	}
	// Enter keeps the addresses.
	if err := f.run("\nha\n", Options{Blocking: "on"}); err != nil || f.read(t, pinnedFile) != "203.0.113.5\n2001:db8::1\n" {
		t.Errorf("%v: %s", err, f.out.String())
	}
}

func TestBlockingStaysOff(t *testing.T) {
	for _, test := range []struct {
		name, input, want string
		change            func(f *fake)
	}{
		{"no console", "203.0.113.5\nno\n", "setup.blocking_no_console", func(*fake) {}},
		{"no address", "\n\n\n\n\n", "setup.too_many", func(*fake) {}},
		{"no nft", "", "setup.blocking_no_nft", func(f *fake) { _ = os.Remove(filepath.Join(f.sys.Root, blocker.NFT)) }},
		{"not set up", "", "setup.not_installed", func(f *fake) { _ = os.Remove(f.path("token")) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _ := installed(t)
			test.change(f)
			if err := f.run(test.input, Options{Blocking: "on"}); err == nil {
				t.Error("no error")
			}
			f.want(t, test.want)
			if len(f.commands) != 0 {
				t.Errorf("commands: %q", f.commands)
			}
		})
	}
}

func TestBlockingThatDoesNotWorkIsSwitchedOff(t *testing.T) {
	f, removed := installed(t)
	f.sys.CheckBlocking = func(context.Context) error { return errors.New("x") }
	if err := f.run("203.0.113.5\nyes\n", Options{Blocking: "on"}); err == nil {
		t.Error("no error")
	}
	f.want(t, "setup.blocking_broken")
	if last := f.commands[len(f.commands)-1]; !strings.HasPrefix(last, "disable --now ") || *removed != 1 {
		t.Errorf("%q, removed %d times", f.commands, *removed)
	}
}

func TestBlockingOff(t *testing.T) {
	f, removed := installed(t)
	if err := f.run("", Options{Blocking: "off"}); err != nil {
		t.Fatal(err)
	}
	f.want(t, "setup.blocking_off")
	if len(f.commands) != 1 || *removed != 1 {
		t.Errorf("%q, removed %d times", f.commands, *removed)
	}
}
