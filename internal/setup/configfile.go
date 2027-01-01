package setup

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"reflect"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/Yescrypt/serverqalqon/internal/config"
)

// The settings are commented out, so that a later version can change a default.
const configTemplate = `# ServerQalqon settings. After a change: sudo systemctl restart serverqalqon-bot
# Lines that start with "#" show the default values.

# The name of this server in messages. Do not use a domain or an IP address.
server_name = "server-1"

# Time zone, and when messages that can wait are sent: the weekly report on
# this day, a reminder about urgent jobs every day.
# timezone = "Asia/Tashkent"
# weekly_day = "monday"
# weekly_time = "09:00"

# Your Telegram user ID. When it is set, no code is needed.
# owner_id = 0

# [projects]
# paths = []          # where to look for projects, full paths
# exclude = []        # folders to skip, full paths
# private_scopes = [] # package names that are never sent anywhere, like "@company/*"

# [checks]
# packages = true
# os = true
# eol = true
# ports = true
# ssh = true
# secret_files = true
# certificates = true # of the sites of Nginx, before they end
# disks = true        # before one is full
# logins = true      # SSH logins and shells that are connected outside
# new_version = true # tell about a new ServerQalqon; it never updates itself

# What kind of device an attacker has (router, camera, server, VPN), from
# internetdb.shodan.io. It gets the address of the attacker. It is free only for
# non-commercial use.
# [lookup]
# shodan = false
`

// The value of a one-line string; what follows it (a comment) is kept.
var serverNameLine = regexp.MustCompile(`(?m)^[ \t]*server_name[ \t]*=[ \t]*("(?:[^"\\\n]|\\.)*"|'[^'\n]*')`)

// readConfig returns the file as it is (nil when missing) and its settings,
// or the defaults when there is no file. A file with mistakes stops the setup.
func (r *runner) readConfig() ([]byte, config.Config, error) {
	path := r.path("config.toml")
	f, err := openRegular(path)
	if errors.Is(err, fs.ErrNotExist) {
		var cfg config.Config
		_, err := toml.Decode(configTemplate, &cfg)
		return nil, cfg, err
	}
	if err != nil {
		return nil, config.Config{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, config.Config{}, err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, config.Config{}, r.configProblems(err)
	}
	return data, cfg, nil
}

// newConfig returns the content to write: the old file with the new alias, or
// the template when there is no file.
func (r *runner) newConfig(old []byte, alias string) ([]byte, error) {
	if old == nil {
		old = []byte(configTemplate)
	}
	content, ok := setServerName(old, alias)
	if !ok {
		return nil, r.stop("setup.alias_by_hand", "path", r.path("config.toml"))
	}
	return content, nil
}

// setServerName changes the alias and no other byte. Each candidate is decoded
// again, because a line inside a multi-line string can look like the setting.
func setServerName(data []byte, alias string) ([]byte, bool) {
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(map[string]string{"server_name": alias}); err != nil {
		return nil, false
	}
	line := buf.String()
	value := strings.TrimSuffix(strings.TrimPrefix(line, "server_name = "), "\n")

	var want config.Config
	meta, err := toml.Decode(string(data), &want)
	if err != nil {
		return nil, false
	}
	want.ServerName = alias

	var candidates [][]byte
	if !meta.IsDefined("server_name") {
		candidates = append(candidates, append([]byte(line), data...))
	}
	for _, m := range serverNameLine.FindAllSubmatchIndex(data, -1) {
		changed := string(data[:m[2]]) + value + string(data[m[3]:])
		candidates = append(candidates, []byte(changed))
	}
	for _, candidate := range candidates {
		var got config.Config
		if _, err := toml.Decode(string(candidate), &got); err == nil && reflect.DeepEqual(got, want) {
			return candidate, true
		}
	}
	return nil, false
}
