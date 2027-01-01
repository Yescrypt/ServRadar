// Package config reads /etc/serverqalqon/config.toml and checks it.
// Problems are returned as translation keys with parameters, so that
// the text shown to the user stays in locales/.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // minimal servers may have no timezone database

	"github.com/BurntSushi/toml"
)

const DefaultPath = "/etc/serverqalqon/config.toml"

type Config struct {
	ServerName string    `toml:"server_name"`
	Timezone   string    `toml:"timezone"` // empty means server local time
	OwnerID    int64     `toml:"owner_id"` // 0 means the owner is linked by code
	WeeklyDay  string    `toml:"weekly_day"`
	WeeklyTime string    `toml:"weekly_time"`
	Projects   Projects  `toml:"projects"`
	Checks     Checks    `toml:"checks"`
	Lookup     Lookup    `toml:"lookup"`
	Channels   []Channel `toml:"channels"`
}

type Projects struct {
	Paths         []string `toml:"paths"`
	Exclude       []string `toml:"exclude"`
	PrivateScopes []string `toml:"private_scopes"`
}

type Checks struct {
	Packages     bool `toml:"packages"`
	OS           bool `toml:"os"`
	EOL          bool `toml:"eol"`
	Ports        bool `toml:"ports"`
	SSH          bool `toml:"ssh"`
	SecretFiles  bool `toml:"secret_files"`
	Certificates bool `toml:"certificates"`
	Disks        bool `toml:"disks"`
	NewVersion   bool `toml:"new_version"` // of ServerQalqon itself
	Logins       bool `toml:"logins"`      // tells events, no findings
}

// Lookup is what may be asked about an address beside RIPEstat.
type Lookup struct {
	Shodan bool `toml:"shodan"` // off at first: it is free only when no money is made with it
}

// NothingOn: a look for a new ServerQalqon or for logins finds nothing to solve.
func (c Checks) NothingOn() bool {
	c.NewVersion, c.Logins = false, false
	return c == Checks{}
}

// And keeps what is on in both.
func (c Checks) And(other Checks) Checks {
	return Checks{Packages: c.Packages && other.Packages, OS: c.OS && other.OS, EOL: c.EOL && other.EOL, Ports: c.Ports && other.Ports,
		SSH: c.SSH && other.SSH, SecretFiles: c.SecretFiles && other.SecretFiles, NewVersion: c.NewVersion && other.NewVersion,
		Certificates: c.Certificates && other.Certificates, Disks: c.Disks && other.Disks,
		Logins: c.Logins && other.Logins}
}

type Channel struct {
	Name string `toml:"name"`
	URL  string `toml:"url"`
}

// Problem is one thing wrong with the file. Code is a translation key.
type Problem struct {
	Code   string
	Params map[string]string
}

// Error holds every problem found in the file.
type Error struct {
	Problems []Problem
}

// Error is for logs only. fmt prints map keys sorted, so the text is stable.
func (e *Error) Error() string {
	parts := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		parts[i] = fmt.Sprintf("%s %q", p.Code, p.Params)
	}
	return "invalid config: " + strings.Join(parts, "; ")
}

func (e *Error) add(code, param, value string) {
	e.Problems = append(e.Problems, Problem{Code: code, Params: map[string]string{param: value}})
}

func defaults() Config {
	return Config{
		ServerName: "server-1",
		Timezone:   "Asia/Tashkent",
		WeeklyDay:  "monday",
		WeeklyTime: "09:00",
		Checks:     Checks{Packages: true, OS: true, EOL: true, Ports: true, SSH: true, SecretFiles: true, Certificates: true, Disks: true, NewVersion: true, Logins: true},
		Channels:   defaultChannels(),
	}
}

func defaultChannels() []Channel {
	return []Channel{
		{Name: "📰 Cyber News", URL: "https://t.me/cybernewsuz"},
		{Name: "💼 Cyber Vakansiya", URL: "https://t.me/CyberVakansiya"},
	}
}

// Load reads the file at path. Every failure is returned as *Error.
// Only the default file may be missing: a path given by hand that does not
// exist is probably mistyped.
func Load(path string) (Config, error) {
	return load(path, path == DefaultPath)
}

func load(path string, mayBeMissing bool) (Config, error) {
	data, err := os.ReadFile(path)
	if mayBeMissing && errors.Is(err, fs.ErrNotExist) {
		return defaults(), nil
	}
	problems := &Error{}
	if err != nil {
		problems.add("config.unreadable", "path", path)
		return Config{}, problems
	}

	cfg := defaults()
	// The decoder would merge the file's channels into the default ones.
	cfg.Channels = nil
	meta, err := toml.Decode(string(data), &cfg)
	if err != nil {
		// The library's message may quote the file, so keep only the line.
		problems.add("config.syntax", "line", errorLine(err))
		return Config{}, problems
	}
	if !meta.IsDefined("channels") {
		cfg.Channels = defaultChannels()
	}

	for _, key := range meta.Undecoded() {
		problems.add("config.unknown_key", "key", key.String())
	}
	check(cfg, problems)
	if len(problems.Problems) > 0 {
		return Config{}, problems
	}
	return cfg, nil
}

// errorLine returns "0" when the library does not tell the line.
// Type mismatches are not a ParseError: their line is only in the message prefix.
func errorLine(err error) string {
	var parseErr toml.ParseError
	if errors.As(err, &parseErr) {
		return strconv.Itoa(parseErr.Position.Line)
	}
	line := 0
	// A failed scan leaves 0, which is the answer for "unknown".
	_, _ = fmt.Sscanf(err.Error(), "toml: line %d", &line)
	return strconv.Itoa(line)
}

func check(cfg Config, problems *Error) {
	checkPaths("projects.paths", cfg.Projects.Paths, problems)
	checkPaths("projects.exclude", cfg.Projects.Exclude, problems)
	for _, scope := range cfg.Projects.PrivateScopes {
		// Anywhere else a "*" would protect nothing, and nobody would notice.
		if strings.Contains(strings.TrimSuffix(scope, "*"), "*") {
			problems.add("config.bad_scope", "value", scope)
		}
	}
	for _, channel := range cfg.Channels {
		if !validChannelURL(channel.URL) {
			problems.add("config.bad_channel_url", "value", channel.URL)
		}
	}
	// The length check rejects "9:00", which time.Parse accepts.
	if _, err := time.Parse("15:04", cfg.WeeklyTime); err != nil || len(cfg.WeeklyTime) != 5 {
		problems.add("config.bad_time", "value", cfg.WeeklyTime)
	}
	if _, err := time.LoadLocation(cfg.Timezone); err != nil {
		problems.add("config.bad_timezone", "value", cfg.Timezone)
	}
	if !validWeekday(cfg.WeeklyDay) {
		problems.add("config.bad_weekday", "value", cfg.WeeklyDay)
	}
}

func checkPaths(key string, paths []string, problems *Error) {
	for _, path := range paths {
		if !strings.HasPrefix(path, "/") {
			addPath(problems, "config.not_absolute", key, path)
		}
		if slices.Contains(strings.Split(path, "/"), "..") {
			addPath(problems, "config.dotdot", key, path)
		}
	}
}

func addPath(problems *Error, code, key, value string) {
	params := map[string]string{"key": key, "value": value}
	problems.Problems = append(problems.Problems, Problem{Code: code, Params: params})
}

func validChannelURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.HasPrefix(raw, "https://t.me/") &&
		u.Host == "t.me" && strings.Trim(u.Path, "/") != ""
}

func validWeekday(day string) bool {
	for d := time.Sunday; d <= time.Saturday; d++ {
		if day == strings.ToLower(d.String()) {
			return true
		}
	}
	return false
}
