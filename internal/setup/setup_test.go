package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Yescrypt/serverqalqon/internal/config"
)

const (
	goodToken  = "123456789:" + "AAHfiqksKZ8WmR2zSjiQ7_vZ0123456-abc"
	otherToken = "987654321:BBHfiqksKZ8WmR2zSjiQ7_vZ0123456-xyz"
)

var (
	errUnknown = errors.New("unknown token")
	testNow    = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
)

type fake struct {
	sys      System
	out      bytes.Buffer
	secrets  []string
	getMe    []error // results in order, then success
	commands []string
	gids     map[uint64]int
	lang     string
}

// newFake is an Ubuntu machine with a temporary folder as its root.
func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{secrets: []string{goodToken}, gids: map[uint64]int{}}
	root := t.TempDir()
	put(t, filepath.Join(root, "etc/os-release"), "NAME=\"Ubuntu\"\nID=ubuntu\n")
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}

	oldUID, oldChown := rootUID, chown
	t.Cleanup(func() { rootUID, chown = oldUID, oldChown })
	rootUID = os.Getuid()
	// Temporary names are random, so the group is remembered by inode.
	chown = func(file *os.File, _, gid int) error {
		info, err := file.Stat()
		if err == nil {
			f.gids[inode(info)] = gid
		}
		return err
	}

	f.sys = System{
		Root: root,
		In:   strings.NewReader(""),
		Out:  &f.out,
		ReadSecret: func() (string, error) {
			if len(f.secrets) == 0 {
				return "", io.EOF
			}
			secret := f.secrets[0]
			f.secrets = f.secrets[1:]
			return secret, nil
		},
		GetMe: func(context.Context, string) (string, error) {
			if len(f.getMe) == 0 {
				return "my_bot", nil
			}
			err := f.getMe[0]
			f.getMe = f.getMe[1:]
			return "my_bot", err
		},
		ErrToken: errUnknown,
		Systemctl: func(_ context.Context, args ...string) error {
			f.commands = append(f.commands, strings.Join(args, " "))
			return nil
		},
		Now:     func() time.Time { return testNow },
		GroupID: 4242,
	}
	return f
}

func inode(info fs.FileInfo) uint64 {
	return info.Sys().(*syscall.Stat_t).Ino
}

// say shows the key and the parameters, so tests can look for them.
func say(key string, params map[string]string) string {
	data, _ := json.Marshal(params)
	return key + " " + string(data)
}

func (f *fake) run(input string, o Options) error {
	f.out.Reset()
	f.sys.In = strings.NewReader(input)
	return Run(context.Background(), f.sys, say, func(l string) { f.lang = l }, o)
}

func (f *fake) path(name string) string {
	return filepath.Join(f.sys.Root, "etc/serverqalqon", name)
}

func (f *fake) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(f.path(name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (f *fake) code(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`"code":"([^"]+)"`).FindStringSubmatch(f.out.String())
	if m == nil {
		t.Fatalf("no code in output:\n%s", f.out.String())
	}
	return m[1]
}

func (f *fake) want(t *testing.T, key string) {
	t.Helper()
	if !strings.Contains(f.out.String(), key+" ") {
		t.Errorf("output lacks %s:\n%s", key, f.out.String())
	}
}

func (f *fake) wantNothingWritten(t *testing.T) {
	t.Helper()
	if _, err := os.Lstat(f.path("")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("settings folder was made: %v", err)
	}
	if len(f.commands) != 0 {
		t.Errorf("systemctl was called: %v", f.commands)
	}
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInstall(t *testing.T) {
	f := newFake(t)
	if err := f.run("2\n\n", Options{}); err != nil {
		t.Fatal(err, f.out.String())
	}
	if f.lang != "en" {
		t.Errorf("lang = %q", f.lang)
	}
	for name, want := range map[string]struct {
		mode fs.FileMode
		gid  int
	}{"token": {0o600, 0}, "config.toml": {0o640, 4242}, "claim": {0o640, 4242}} {
		info, err := os.Lstat(f.path(name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != want.mode || f.gids[inode(info)] != want.gid {
			t.Errorf("%s: mode %v gid %d", name, info.Mode(), f.gids[inode(info)])
		}
	}
	if info, _ := os.Lstat(f.path("")); info.Mode().Perm() != 0o755 {
		t.Errorf("folder mode %v", info.Mode())
	}
	if f.read(t, "token") != goodToken+"\n" {
		t.Error("wrong token file")
	}
	cfg, err := config.Load(f.path("config.toml"))
	if err != nil || cfg.ServerName != "server-1" {
		t.Errorf("config: %q %v", cfg.ServerName, err)
	}
	want := []string{"restart " + socketUnit + " " + botUnit, "enable " + socketUnit + " " + botUnit}
	if !slices.Equal(f.commands, want) {
		t.Errorf("commands %v", f.commands)
	}
	if strings.Contains(f.out.String(), goodToken) {
		t.Error("token in output")
	}
	f.want(t, "setup.bot")

	code := f.code(t)
	if !regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`).MatchString(code) {
		t.Errorf("code %q", code)
	}
	claim, err := ReadClaim(f.path("claim"))
	if err != nil {
		t.Fatal(err)
	}
	if claim.Lang != "en" || !claim.ExpiresAt.Equal(testNow.Add(10*time.Minute)) {
		t.Errorf("claim %+v", claim)
	}
	if raw := f.read(t, "claim"); strings.Contains(raw, code) || strings.Contains(raw, strings.ReplaceAll(code, "-", "")) {
		t.Error("claim holds the code")
	}

	soon := testNow.Add(time.Minute)
	loose := " " + strings.ToLower(strings.ReplaceAll(code, "-", " – ")) + " "
	for _, typed := range []string{code, strings.ReplaceAll(code, "-", ""), loose} {
		if !claim.Matches(typed, soon) {
			t.Errorf("%q does not match", typed)
		}
	}
	for _, typed := range []string{"", "AAAA-AAAA", code + "A", code[:8]} {
		if claim.Matches(typed, soon) {
			t.Errorf("%q matches", typed)
		}
	}
	if claim.Matches(code, testNow.Add(10*time.Minute)) {
		t.Error("expired code matches")
	}
	if (Claim{ExpiresAt: soon}).Matches("", testNow) {
		t.Error("empty claim matches")
	}
}

func TestSystemCheck(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, root string){
		"setup.bad_os": func(t *testing.T, root string) {
			put(t, filepath.Join(root, "etc/os-release"), "ID=fedora\nID_LIKE=debian\n")
		},
		"setup.no_systemd": func(t *testing.T, root string) {
			os.Remove(filepath.Join(root, "run/systemd/system"))
		},
	} {
		f := newFake(t)
		change(t, f.sys.Root)
		if f.run("", Options{Lang: "en"}) == nil {
			t.Fatal(name, "accepted")
		}
		f.want(t, name)
		f.wantNothingWritten(t)
	}
	f := newFake(t)
	put(t, filepath.Join(f.sys.Root, "etc/os-release"), "ID=\"debian\"\n")
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Error(err)
	}
}

func TestTokenTries(t *testing.T) {
	f := newFake(t)
	f.secrets = []string{"short", goodToken, "  " + otherToken + " "}
	f.getMe = []error{errUnknown}
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	f.want(t, "setup.token_form")
	f.want(t, "setup.token_unknown")
	if f.read(t, "token") != otherToken+"\n" {
		t.Error("wrong token saved")
	}

	f = newFake(t)
	f.secrets = []string{"a", "b", "c", "d", "e", goodToken}
	if f.run("", Options{Lang: "en"}) == nil || len(f.secrets) != 1 {
		t.Errorf("not stopped after 5 tries, left %d", len(f.secrets))
	}
	f.wantNothingWritten(t)
}

func TestNetworkFailure(t *testing.T) {
	f := newFake(t)
	// Like a real HTTP error, it holds the token.
	down := errors.New("Get https://api.telegram.org/bot" + goodToken + "/getMe: timeout")
	f.getMe = []error{down, down, down, down, down, down}
	if err := f.run(strings.Repeat("\n", 7), Options{Lang: "en"}); err != nil {
		t.Fatal(err, f.out.String())
	}
	f.want(t, "setup.network")
	if strings.Contains(f.out.String(), goodToken) {
		t.Error("token in output")
	}

	f = newFake(t)
	f.getMe = []error{down}
	err := f.run("", Options{Lang: "en"}) // end of input instead of "try again"
	if err == nil || strings.Contains(err.Error()+f.out.String(), goodToken) {
		t.Errorf("err = %v", err)
	}
	f.want(t, "setup.stopped")
	f.wantNothingWritten(t)
}

func TestStopped(t *testing.T) {
	for _, input := range []string{"", "half a line"} {
		f := newFake(t)
		if f.run(input, Options{Lang: "en"}) == nil {
			t.Fatal("end of input accepted")
		}
		f.want(t, "setup.stopped")
		f.wantNothingWritten(t)
	}

	// Ctrl+C while waiting for the alias.
	f := newFake(t)
	reader, writer := io.Pipe()
	defer writer.Close()
	f.sys.In = reader
	ctx, cancel := context.WithCancel(context.Background())
	f.sys.GetMe = func(context.Context, string) (string, error) {
		time.AfterFunc(10*time.Millisecond, cancel)
		return "my_bot", nil
	}
	err := Run(ctx, f.sys, say, func(string) {}, Options{Lang: "en"})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	f.want(t, "setup.stopped")
	f.wantNothingWritten(t)
}

func TestAlias(t *testing.T) {
	for _, bad := range []string{`a"b`, "a\nb", "a\x00b", "a\x1b[31m", "a\tb", "x'y", "a=b", "[t]", strings.Repeat("a", 41), "\xff", ""} {
		if validAlias(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"server-1", "Бухгалтерия 2", "web_1.prod", strings.Repeat("я", 40)} {
		if !validAlias(good) {
			t.Errorf("%q refused", good)
		}
	}

	f := newFake(t)
	if err := f.run("a\"\nserver_name\x07\nmy shop\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	f.want(t, "setup.alias_bad")
	if cfg, err := config.Load(f.path("config.toml")); err != nil || cfg.ServerName != "my shop" {
		t.Errorf("%q %v", cfg.ServerName, err)
	}

	f = newFake(t)
	if f.run(strings.Repeat("\"\n", 5), Options{Lang: "en"}) == nil {
		t.Error("not stopped after 5 wrong aliases")
	}
	f.wantNothingWritten(t)

	// Even a value that the checks would refuse cannot break out of the string.
	hostile := "a\"\n[projects]\x00"
	out, ok := setServerName([]byte(configTemplate), hostile)
	put(t, f.path("config.toml"), string(out))
	if cfg, err := config.Load(f.path("config.toml")); !ok || err != nil || cfg.ServerName != hostile {
		t.Errorf("%v %q %v", ok, cfg.ServerName, err)
	}
}

func TestExistingConfig(t *testing.T) {
	const old = "# mine\r\ntimezone = \"UTC\"\n  server_name='old.example'   # keep me\n\n" +
		"[projects]\npaths = [\n  \"/srv\", # here\n]\n"
	f := newFake(t)
	put(t, f.path("config.toml"), old)
	if err := f.run("new\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err, f.out.String())
	}
	if got, want := f.read(t, "config.toml"), strings.Replace(old, "'old.example'", `"new"`, 1); got != want {
		t.Errorf("got %q", got)
	}
	f.secrets = []string{goodToken}
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out.String(), `"default":"new"`) {
		t.Error("present alias is not the default")
	}
}

func TestSetServerName(t *testing.T) {
	for old, want := range map[string]string{
		"# c\n[checks]\nssh = false\n": "server_name = \"new\"\n# c\n[checks]\nssh = false\n",
		"":                             "server_name = \"new\"\n",
		"timezone = \"\"\"\nserver_name = 'x'\"\"\"\nserver_name = 'y'\n": "timezone = \"\"\"\nserver_name = 'x'\"\"\"\nserver_name = \"new\"\n",
	} {
		if got, ok := setServerName([]byte(old), "new"); !ok || string(got) != want {
			t.Errorf("%q: got %v %q", old, ok, got)
		}
	}
	// A form that cannot be changed safely is refused.
	if got, ok := setServerName([]byte("server_name = \"\"\"\nx\"\"\"\n"), "new"); ok {
		t.Errorf("changed to %q", got)
	}
}

func TestBadConfig(t *testing.T) {
	f := newFake(t)
	put(t, f.path("config.toml"), "colour = 1\n")
	if f.run("", Options{Lang: "en"}) == nil {
		t.Fatal("accepted")
	}
	f.want(t, "setup.bad_config")
	f.want(t, "config.unknown_key")
	if f.read(t, "config.toml") != "colour = 1\n" || len(f.secrets) != 1 {
		t.Error("file touched or token asked")
	}
}

func TestTemplate(t *testing.T) {
	all := regexp.MustCompile(`(?m)^# (\[|\w+ = )`).ReplaceAllString(configTemplate, "$1")
	path := filepath.Join(t.TempDir(), "config.toml")
	for _, content := range []string{configTemplate, all} {
		put(t, path, content)
		if _, err := config.Load(path); err != nil {
			t.Error(err)
		}
	}
}

func TestOwnerID(t *testing.T) {
	f := newFake(t)
	put(t, f.path("config.toml"), "owner_id = 7\n")
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	f.want(t, "setup.owner_set")
	f.secrets = nil
	if err := f.run("", Options{Lang: "en", NewCode: true}); err != nil {
		t.Fatal(err)
	}
	f.want(t, "setup.owner_set")
	if _, err := os.Lstat(f.path("claim")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("claim was made")
	}
}

func TestNewCodeAndToken(t *testing.T) {
	for _, o := range []Options{{Lang: "en", NewCode: true}, {Lang: "en", NewToken: true}} {
		f := newFake(t)
		if f.run("", o) == nil {
			t.Fatal("accepted without installation")
		}
		f.want(t, "setup.not_installed")
		f.wantNothingWritten(t)
	}

	f := newFake(t)
	if err := f.run("2\nshop\n", Options{}); err != nil {
		t.Fatal(err)
	}
	first := f.code(t)
	cfg, claim := f.read(t, "config.toml"), f.read(t, "claim")
	f.commands, f.lang = nil, ""

	if err := f.run("", Options{NewCode: true}); err != nil {
		t.Fatal(err)
	}
	if f.lang != "en" || len(f.commands) != 0 || f.code(t) == first || f.read(t, "claim") == claim {
		t.Errorf("new code: lang %q commands %v", f.lang, f.commands)
	}

	claim = f.read(t, "claim")
	f.secrets = []string{otherToken}
	if err := f.run("", Options{NewToken: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.commands, []string{"restart " + botUnit}) {
		t.Errorf("commands %v", f.commands)
	}
	if f.read(t, "token") != otherToken+"\n" || f.read(t, "claim") != claim || f.read(t, "config.toml") != cfg {
		t.Error("wrong files changed")
	}
}

func TestSystemctlFailureThenAgain(t *testing.T) {
	f := newFake(t)
	good := f.sys.Systemctl
	f.sys.Systemctl = func(_ context.Context, args ...string) error {
		if args[0] == "enable" { // install.sh would skip the setup next time
			t.Error("enabled before the services run and the code is shown")
		}
		return errors.New("no unit")
	}
	if f.run("\n", Options{Lang: "en"}) == nil {
		t.Fatal("error lost")
	}
	f.want(t, "setup.failed")
	if strings.Contains(f.out.String(), "setup.code") {
		t.Error("code shown for services that did not start")
	}
	put(t, f.path(".setup-123"), goodToken) // left by a killed run
	f.sys.Systemctl, f.secrets = good, []string{goodToken}
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(f.path(""))
	if len(entries) != 3 {
		t.Errorf("files: %v", entries)
	}
}

func TestBadFolder(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, f *fake){
		"writable": func(t *testing.T, f *fake) {
			os.MkdirAll(f.path(""), 0o755)
			os.Chmod(f.path(""), 0o775)
		},
		"symlink": func(t *testing.T, f *fake) {
			if err := os.Symlink(t.TempDir(), f.path("")); err != nil {
				t.Fatal(err)
			}
		},
		"file":  func(t *testing.T, f *fake) { put(t, f.path(""), "") },
		"owner": func(t *testing.T, f *fake) { os.MkdirAll(f.path(""), 0o755); rootUID++ },
	} {
		f := newFake(t)
		prepare(t, f)
		if f.run("\n", Options{Lang: "en"}) == nil {
			t.Error(name, "accepted")
		}
		f.want(t, "setup.bad_folder")
		if len(f.secrets) != 1 || len(f.commands) != 0 {
			t.Error(name, "went on")
		}
	}
}

// snapshot lists every entry below dir with its mode, time and content.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var list strings.Builder
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var data []byte
		if d.Type().IsRegular() { // a link is compared by its target only
			if data, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		link, _ := os.Readlink(path)
		list.WriteString(path + " " + info.Mode().String() + " " + info.ModTime().String() + " " + link + " " + string(data) + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return list.String()
}

func TestBotFolderUntouched(t *testing.T) {
	f := newFake(t)
	lib := filepath.Join(f.sys.Root, "var/lib/serverqalqon")
	put(t, filepath.Join(lib, "victim"), "server_name = \"x\"\n")
	for _, name := range []string{"token", "claim", "config.toml"} {
		os.MkdirAll(f.path(""), 0o755)
		if err := os.Symlink(filepath.Join(lib, "victim"), f.path(name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(f.path(name), filepath.Join(lib, name)); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshot(t, lib)

	// A linked config stops the setup, linked token and claim are replaced.
	if f.run("\n", Options{Lang: "en"}) == nil {
		t.Error("linked config accepted")
	}
	os.Remove(f.path("config.toml"))
	f.secrets = []string{goodToken}
	if err := f.run("\n", Options{Lang: "en"}); err != nil {
		t.Fatal(err, f.out.String())
	}
	for _, name := range []string{"token", "claim"} {
		if !isRegular(f.path(name)) {
			t.Error(name, "is still a link")
		}
	}
	if after := snapshot(t, lib); after != before {
		t.Errorf("bot folder changed:\n%s\n%s", before, after)
	}
}

func TestReadClaim(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "claim")
	if _, err := ReadClaim(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	for _, content := range []string{"nonsense", `{"lang":"` + strings.Repeat("a", 5000) + `"}`} {
		put(t, path, content)
		if _, err := ReadClaim(path); err == nil {
			t.Error("accepted")
		}
	}
	link, fifo := filepath.Join(dir, "link"), filepath.Join(dir, "fifo")
	put(t, path, "{}")
	if err := errors.Join(os.Symlink(path, link), syscall.Mkfifo(fifo, 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, fifo, dir} {
		if _, err := ReadClaim(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestProductionParts(t *testing.T) {
	cmd := systemctlCommand(context.Background(), "restart", botUnit)
	if cmd.Path != "/usr/bin/systemctl" || !slices.Equal(cmd.Env, []string{"LC_ALL=C"}) || len(cmd.Args) != 3 {
		t.Errorf("%v %v %v", cmd.Path, cmd.Args, cmd.Env)
	}
	file, err := os.Create(filepath.Join(t.TempDir(), "not-a-terminal"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := SecretReader(context.Background(), file, io.Discard)(); err == nil {
		t.Error("read a secret from a plain file")
	}
}

func TestReadStars(t *testing.T) {
	for _, test := range []struct{ typed, want, shown string }{
		{"abc\r", "abc", "***"},
		{"abc\n", "abc", "***"},
		{"ax\x7fb\r", "ab", "**\b \b*"},
		{"\x7fab\r", "ab", "**"},
		{"no\x15ok\r", "ok", "**\b \b\b \b**"},
		{"\x1b[200~ab c\x1b[201~\x1b[A\x1bOB\r", "abc", "***"}, // a paste with marks, arrows
	} {
		in, out := strings.NewReader(test.typed+"rest"), &bytes.Buffer{}
		got, err := readStars(in, out)
		if err != nil || got != test.want || out.String() != test.shown {
			t.Errorf("%q: %q, %v, shown %q", test.typed, got, err, out)
		}
		if in.Len() != len("rest") {
			t.Errorf("%q: something of the next answer was read", test.typed)
		}
	}
	for typed, want := range map[string]error{"a\x03": context.Canceled, "\x04": io.EOF, "ab": io.EOF} {
		if got, err := readStars(strings.NewReader(typed), io.Discard); !errors.Is(err, want) || got != "" {
			t.Errorf("%q: %q, %v", typed, got, err)
		}
	}
}

func TestSpinner(t *testing.T) {
	var out bytes.Buffer
	Spinner(&out)("working")()
	if !strings.Contains(out.String(), "working") || !strings.HasSuffix(out.String(), "\r\033[K") {
		t.Errorf("%q", out.String())
	}
}

// The installer runs setup with "</dev/tty", which can only be read.
func TestStarsOnAReadOnlyTerminal(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no terminals here:", err)
	}
	defer master.Close()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDONLY|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	if _, err := master.WriteString("abc\n"); err != nil {
		t.Fatal(err)
	}
	stars := &strings.Builder{}
	if got, err := SecretReader(t.Context(), terminal, stars)(); got != "abc" || err != nil || stars.String() != "***" {
		t.Errorf("%q %q %v", got, stars, err)
	}
}
