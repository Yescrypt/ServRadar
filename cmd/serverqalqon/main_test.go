package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// runWith runs the program with the given environment and returns its output.
func runWith(env map[string]string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut, func(name string) string { return env[name] })
	return code, out.String(), errOut.String()
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExitCodesAndStreams(t *testing.T) {
	good := writeConfig(t, `server_name = "test"`)
	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string // expected part; empty means the stream must be empty
		stderr string
	}{
		{"no command", nil, 2, "", "Usage:"},
		{"unknown", []string{"fly"}, 2, "", "Unknown command: fly"},
		{"unknown shows usage", []string{"fly"}, 2, "", "Usage:"},
		{"help", []string{"help"}, 0, "Usage:", ""},
		{"-h", []string{"-h"}, 0, "Usage:", ""},
		{"--help", []string{"--help"}, 0, "Usage:", ""},
		{"version", []string{"version"}, 0, "serverqalqon dev ", ""},
		{"version extra", []string{"version", "x"}, 2, "", "Usage:"},
		{"help extra", []string{"help", "x"}, 2, "", "Usage:"},
		{"setup without root", []string{"setup", "--lang", "en"}, 1, "", "sudo serverqalqon setup"},
		{"token as argument", []string{"setup", "--token", "1:x"}, 2, "", "Usage:"},
		{"token as argument 2", []string{"setup", "1:x"}, 2, "", "Usage:"},
		{"setup in another language", []string{"setup", "--lang", "ru"}, 2, "", "Usage:"},
		{"bot without systemd", []string{"bot", "--config", good}, 1, "CREDENTIALS_DIRECTORY", "no usable token"},
		{"collector", []string{"collector", "--config=" + good}, 1, "collector stopped", ""}, /* only systemd can start it */
		{"json is only for scan", []string{"bot", "--json"}, 2, "", "Usage:"},
		{"bad flag", []string{"scan", "--nope"}, 2, "", "Usage:"},
		{"missing value", []string{"scan", "--config"}, 2, "", "Usage:"},
		{"extra argument", []string{"scan", "--config", good, "x"}, 2, "", "Usage:"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			code, stdout, stderr := runWith(nil, test.args...)
			if code != test.code {
				t.Errorf("exit code = %d, want %d", code, test.code)
			}
			checkStream(t, "stdout", stdout, test.stdout)
			checkStream(t, "stderr", stderr, test.stderr)
		})
	}
}

func checkStream(t *testing.T, name, got, want string) {
	t.Helper()
	if want == "" && got != "" {
		t.Errorf("%s = %q, want empty", name, got)
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", name, got, want)
	}
}

func TestAllConfigProblemsArePrinted(t *testing.T) {
	path := writeConfig(t, "weekly_time = \"9:00\"\nweekly_day = \"<someday>\"\nnope = 1\n")
	code, stdout, stderr := runWith(nil, "scan", "--config", path)
	if code != 1 || stdout != "" {
		t.Errorf("code = %d, stdout = %q", code, stdout)
	}
	// "<someday>" must reach the terminal as typed, not HTML-escaped.
	for _, want := range []string{path, "Unknown setting nope", "(now: 9:00)", "(now: <someday>)"} {
		checkStream(t, "stderr", stderr, want)
	}
}

func TestUzbek(t *testing.T) {
	_, english, _ := runWith(map[string]string{"LANG": "en_US.UTF-8"}, "help")
	_, uzbek, _ := runWith(map[string]string{"LANG": "uz_UZ.UTF-8"}, "help")
	if english == uzbek {
		t.Errorf("uz help is the same as en: %q", uzbek)
	}
}

func TestLanguage(t *testing.T) {
	tests := []struct {
		env  map[string]string
		want string
	}{
		{nil, "en"},
		{map[string]string{"LANG": "uz_UZ"}, "uz"},
		{map[string]string{"LC_MESSAGES": "uz", "LANG": "en_US"}, "uz"},
		{map[string]string{"LC_ALL": "C", "LC_MESSAGES": "uz", "LANG": "uz"}, "en"},
	}
	for _, test := range tests {
		got := language(func(name string) string { return test.env[name] })
		if got != test.want {
			t.Errorf("language(%v) = %q, want %q", test.env, got, test.want)
		}
	}
}

func TestCollectorIgnoresBrokenConfig(t *testing.T) {
	path := writeConfig(t, "nonsense = 1\n")
	_, stdout, stderr := runWith(nil, "collector", "--config", path)
	checkStream(t, "stdout", stdout, "collector stopped") // it got as far as asking for its socket
	if stderr != "" {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestTokenInConfigIsHidden(t *testing.T) {
	secret := strings.Repeat("Ab_-9", 7)
	token := strings.Repeat("1", 9) + ":" + secret
	path := writeConfig(t, "[[channels]]\nurl = \"https://api.telegram.org/bot"+token+"/\"\n")
	_, _, stderr := runWith(nil, "bot", "--config", path)
	checkStream(t, "stderr", stderr, "[token hidden]")
	if strings.Contains(stderr, secret) {
		t.Errorf("token is visible: %s", stderr)
	}
}

func TestControlCharactersAreStripped(t *testing.T) {
	// TOML turns the \u escapes into real control characters.
	path := writeConfig(t, `weekly_day = "a\u001b[31mb\u0007\u009b\u202ec\nd"`)
	_, _, stderr := runWith(nil, "scan", "--config", path)
	checkStream(t, "stderr", stderr, "(now: a[31mbcd)")

	for _, args := range [][]string{{"x\x1b]0;y"}, {"scan", "--\x1b[2J"}, {"scan", "--config", "/\x1b/\x00"}} {
		_, _, stderr := runWith(nil, args...)
		if strings.ContainsAny(stderr, "\x1b\x00") {
			t.Errorf("args %q: stderr has control characters: %q", args, stderr)
		}
	}
}

func TestCommit(t *testing.T) {
	revision := debug.BuildSetting{Key: "vcs.revision", Value: "abc"}
	modified := debug.BuildSetting{Key: "vcs.modified", Value: "true"}
	tests := []struct {
		settings []debug.BuildSetting
		ok       bool
		want     string
	}{
		{nil, false, "unknown"},
		{nil, true, "unknown"},
		{[]debug.BuildSetting{revision}, true, "abc"},
		{[]debug.BuildSetting{revision, modified}, true, "abc-dirty"},
	}
	for _, test := range tests {
		got := commit(&debug.BuildInfo{Settings: test.settings}, test.ok)
		if got != test.want {
			t.Errorf("commit(%v, %v) = %q, want %q", test.settings, test.ok, got, test.want)
		}
	}
}
