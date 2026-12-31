package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func problemsOf(t *testing.T, path string) []Problem {
	t.Helper()
	_, err := Load(path)
	var configErr *Error
	if !errors.As(err, &configErr) {
		t.Fatalf("want *Error, got %v", err)
	}
	return configErr.Problems
}

func TestLoadValid(t *testing.T) {
	got, err := Load(write(t, `
server_name = "web"
timezone = ""
owner_id = 5000000000
weekly_day = "sunday"
weekly_time = "23:59"
[projects]
paths = ["/srv/app", "/srv/a..b"]
exclude = ["/srv/old"]
private_scopes = ["@acme"]
[checks]
ssh = false
`))
	if err != nil {
		t.Fatal(err)
	}
	want := defaults()
	want.ServerName, want.Timezone, want.OwnerID = "web", "", 5000000000
	want.WeeklyDay, want.WeeklyTime = "sunday", "23:59"
	want.Projects = Projects{
		Paths:         []string{"/srv/app", "/srv/a..b"},
		Exclude:       []string{"/srv/old"},
		PrivateScopes: []string{"@acme"},
	}
	want.Checks.SSH = false // the other checks keep their default
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestLoadMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "none.toml")
	got, err := load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, defaults()) {
		t.Errorf("got %+v, want defaults", got)
	}

	// A path given by hand must exist.
	_, err = Load(path)
	var bad *Error
	if !errors.As(err, &bad) || bad.Problems[0].Code != "config.unreadable" {
		t.Errorf("got %v, want config.unreadable", err)
	}
}

func TestCustomChannelsReplaceDefaults(t *testing.T) {
	got, err := Load(write(t, "[[channels]]\nurl = \"https://t.me/mine\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Channel{{URL: "https://t.me/mine"}} // no name inherited from a default
	if !reflect.DeepEqual(got.Channels, want) {
		t.Errorf("got %+v, want %+v", got.Channels, want)
	}
}

func TestProblems(t *testing.T) {
	value := func(code, v string) Problem {
		return Problem{code, map[string]string{"value": v}}
	}
	key := func(k string) Problem {
		return Problem{"config.unknown_key", map[string]string{"key": k}}
	}
	path := func(code, k, v string) Problem {
		return Problem{code, map[string]string{"key": k, "value": v}}
	}
	channel := func(url string) string { return "[[channels]]\nurl = \"" + url + "\"" }
	badURL := func(url string) []Problem { return []Problem{value("config.bad_channel_url", url)} }

	tests := []struct {
		name    string
		content string
		want    []Problem
	}{
		{"unknown top key", `colour = "red"`, []Problem{key("colour")}},
		{"unknown nested key", "[checks]\ndns = true", []Problem{key("checks.dns")}},
		{"relative path", "[projects]\npaths = [\"srv/app\"]",
			[]Problem{path("config.not_absolute", "projects.paths", "srv/app")}},
		{"dotdot", "[projects]\nexclude = [\"/srv/../etc\"]",
			[]Problem{path("config.dotdot", "projects.exclude", "/srv/../etc")}},
		{"http url", channel("http://t.me/x"), badURL("http://t.me/x")},
		{"lookalike host", channel("https://t.me.evil.com/x"), badURL("https://t.me.evil.com/x")},
		{"bare url", channel("https://t.me/"), badURL("https://t.me/")},
		{"short hour", `weekly_time = "9:00"`, []Problem{value("config.bad_time", "9:00")}},
		{"hour 24", `weekly_time = "24:00"`, []Problem{value("config.bad_time", "24:00")}},
		{"bad zone", `timezone = "Mars/Base"`, []Problem{value("config.bad_timezone", "Mars/Base")}},
		{"star inside", "[projects]\nprivate_scopes = [\"@a-*/x\", \"b-*\"]", []Problem{value("config.bad_scope", "@a-*/x")}},
		{"capital day", `weekly_day = "Monday"`, []Problem{value("config.bad_weekday", "Monday")}},
		{"several at once", "colour = 1\nweekly_day = \"x\"\nweekly_time = \"y\"\n[projects]\npaths = [\"..\"]",
			[]Problem{
				key("colour"),
				path("config.not_absolute", "projects.paths", ".."),
				path("config.dotdot", "projects.paths", ".."),
				value("config.bad_time", "y"),
				value("config.bad_weekday", "x"),
			}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := problemsOf(t, write(t, test.content))
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestUnreadable(t *testing.T) {
	dir := t.TempDir()
	want := []Problem{{"config.unreadable", map[string]string{"path": dir}}}
	if got := problemsOf(t, dir); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestDecodeErrorsDoNotLeakContent(t *testing.T) {
	tests := []struct {
		name, content, line string
	}{
		{"syntax", "server_name = \"a\"\ntoken = hunter2secret", "2"},
		{"unclosed string", "server_name = \"hunter2secret", "1"},
		{"type mismatch", "\nweekly_time = 9", "2"},
		{"text for number", `owner_id = "hunter2secret"`, "1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Load(write(t, test.content))
			var configErr *Error
			if !errors.As(err, &configErr) {
				t.Fatalf("want *Error, got %v", err)
			}
			want := []Problem{{"config.syntax", map[string]string{"line": test.line}}}
			if !reflect.DeepEqual(configErr.Problems, want) {
				t.Errorf("got %v, want %v", configErr.Problems, want)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("content leaked: %v", err)
			}
		})
	}
}
