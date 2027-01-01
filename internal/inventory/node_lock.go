// The lock files of npm, yarn and pnpm. A file has up to 50 MB and may be
// hostile: JSON is read token by token and YAML line by line (there is no YAML
// library), so that the package limit can stop the reading early.
package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// maxJSONDepth is far above real lock files, also for the nested ones of v1.
const (
	maxJSONDepth       = 1000
	maxDependencyDepth = 100
)

var (
	errFormat = errors.New("unexpected format")
	errStop   = errors.New("enough") // the set is full or the time is over
)

type lockEntry struct {
	Name, Version string
	Dev, Link     bool
}

// parsePackageLock reads package-lock.json of version 1, 2 or 3, and
// node_modules/.package-lock.json, which has the form of version 3.
func parsePackageLock(s *nodeScan, content []byte) error {
	decoder, err := jsonDecoder(content)
	if err != nil {
		return err
	}
	known := false
	err = readObject(decoder, func(key string) error {
		switch key {
		case "packages":
			known = true
			if err := s.lockPackages(decoder); err != nil {
				return err
			}
			return errStop // "dependencies" of v2 repeats the same packages
		case "dependencies":
			known = true
			return s.lockDependencies(decoder, 1)
		case "lockfileVersion":
			known = true
		}
		return skipValue(decoder)
	})
	if errors.Is(err, errStop) {
		return nil
	}
	if err == nil && !known {
		return errFormat
	}
	return err
}

// readObject calls value for every key; value must consume what follows it.
func readObject(decoder *json.Decoder, value func(key string) error) error {
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errFormat
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return errFormat
		}
		if err := value(key); err != nil {
			return err
		}
	}
	_, err := decoder.Token() // the "}", missing in a cut file
	return err
}

// maxJSONText is far above every name, version and description.
const maxJSONText = 1 << 20

// jsonDecoder refuses a file with a huge text. Decoding one of 50 MB takes more
// memory than the collector may use, so a user could end every scan with it.
func jsonDecoder(content []byte) (*json.Decoder, error) {
	inText, start := false, 0
	for i := 0; i < len(content); i++ {
		switch {
		case content[i] == '"':
			if inText && i-start > maxJSONText {
				return nil, errFormat
			}
			inText, start = !inText, i
		case content[i] == '\\' && inText:
			i++ // an escaped quote does not end the text
		}
	}
	if inText { // cut off, and the decoder would collect all of the rest
		return nil, errFormat
	}
	return json.NewDecoder(bytes.NewReader(content)), nil
}

// skipValue reads over one value without keeping it.
func skipValue(decoder *json.Decoder) error {
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
		if depth > maxJSONDepth {
			return errFormat
		}
	}
}

// lockPackages reads "packages" of v2 and v3: the keys are folders.
func (s *nodeScan) lockPackages(decoder *json.Decoder) error {
	return readObject(decoder, func(key string) error {
		var entry lockEntry
		if err := decoder.Decode(&entry); err != nil {
			return err
		}
		// Without the limit, a file of empty entries would fill the memory. What
		// is missing here only makes us read the folders.
		folder, ok := strings.CutPrefix(key, "node_modules/")
		if ok && s.listed != nil && len(s.listed) < maxPackages && !strings.Contains(folder, "/node_modules/") {
			s.listed[folder] = entry.Version
		}
		// Without node_modules/ it is the project itself or a local folder.
		start := strings.LastIndex(key, "node_modules/")
		if start < 0 || entry.Link {
			return nil
		}
		name := key[start+len("node_modules/"):]
		if entry.Name != "" { // an alias: npm install foo@npm:bar
			name = entry.Name
		}
		if s.ctx.Err() != nil || !s.add(name, entry.Version, entry.Dev) {
			return errStop
		}
		return nil
	})
}

// lockDependencies reads "dependencies" of v1, which are nested.
func (s *nodeScan) lockDependencies(decoder *json.Decoder, depth int) error {
	if depth > maxDependencyDepth {
		return errFormat
	}
	return readObject(decoder, func(name string) error {
		var entry lockEntry
		err := readObject(decoder, func(key string) error {
			switch key {
			case "version":
				return decoder.Decode(&entry.Version)
			case "dev":
				return decoder.Decode(&entry.Dev)
			case "dependencies":
				return s.lockDependencies(decoder, depth+1)
			}
			return skipValue(decoder)
		})
		if err != nil {
			return err
		}
		if s.ctx.Err() != nil || !s.add(name, entry.Version, entry.Dev) {
			return errStop
		}
		return nil
	})
}

// parseYarnLock reads the classic form (version "1.0.0") and the berry form
// (version: 1.0.0). Neither says which packages are for development. An empty
// file is not a list without packages: yarn writes a header even then.
func parseYarnLock(s *nodeScan, content []byte) error {
	name := "" // of the entry we are in, empty when it is skipped
	isLock := false
	for raw := range bytes.Lines(content) {
		if s.ctx.Err() != nil {
			return nil
		}
		line := strings.TrimRight(string(raw), "\r\n")
		switch {
		case line == "" || line[0] == '#':
			isLock = isLock || strings.HasPrefix(line, "# yarn lockfile v")
		case line[0] != ' ':
			key, ok := strings.CutSuffix(line, ":")
			if !ok {
				return errFormat
			}
			isLock = true
			var outside bool
			if name, outside = yarnName(key); outside {
				s.outside++
			}
		case name != "" && (strings.HasPrefix(line, "  version ") || strings.HasPrefix(line, "  version:")):
			version := strings.Trim(line[len("  version "):], ` "`)
			if !s.add(name, version, false) {
				return nil
			}
			name = ""
		}
	}
	if !isLock {
		return errFormat
	}
	return nil
}

// yarnName takes a key such as `"a@^1.0.0", "a@^1.2.0"`. The name is "" for
// packages that are not from the registry, and outside tells that such a
// package is not a local one either.
func yarnName(key string) (name string, outside bool) {
	spec, _, _ := strings.Cut(key, ", ")
	spec = strings.Trim(spec, `"`)
	at := strings.Index(spec[min(1, len(spec)):], "@") + 1
	if at <= 0 {
		return "", false
	}
	name, wanted := spec[:at], spec[at+1:]
	if alias, ok := strings.CutPrefix(wanted, "npm:"); ok {
		wanted, _, _ = strings.Cut(alias, "::") // berry adds the archive address
		if at := strings.LastIndex(wanted, "@"); at > 0 {
			name, wanted = wanted[:at], wanted[at+1:] // "foo@npm:bar@^1" is bar
		} else if strings.HasPrefix(wanted, "@") {
			name, wanted = wanted, ""
		}
	}
	// A range has neither; file:, workspace:, patch:, git and URLs do.
	if strings.ContainsAny(wanted, ":/") {
		return "", !localPackage(wanted)
	}
	return name, false
}

// pnpmLock is the position in pnpm-lock.yaml.
type pnpmLock struct {
	scan          *nodeScan
	major         string // of lockfileVersion
	inPackages    bool
	name, version string // of the entry we are in
	dev           bool
}

// parsePnpmLock reads only the "packages" section. Version 9 does not say there
// which packages are for development.
func parsePnpmLock(s *nodeScan, content []byte) error {
	lock := &pnpmLock{scan: s}
	for raw := range bytes.Lines(content) {
		if s.ctx.Err() != nil {
			return nil
		}
		if !lock.line(strings.TrimRight(string(raw), "\r\n")) {
			return nil
		}
	}
	if lock.major == "" {
		return errFormat
	}
	lock.flush()
	return nil
}

// line returns false when the set is full.
func (l *pnpmLock) line(line string) bool {
	switch {
	case line == "":
	case line[0] != ' ': // a new section
		if version, ok := strings.CutPrefix(line, "lockfileVersion:"); ok {
			l.major, _, _ = strings.Cut(strings.Trim(version, ` '"`), ".")
		}
		l.inPackages = line == "packages:"
		return l.flush()
	case !l.inPackages:
	case strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   "):
		ok := l.flush()
		key := strings.TrimSuffix(strings.TrimSuffix(line[2:], " {}"), ":")
		l.name, l.version = splitPnpmKey(strings.Trim(key, `'"`), l.major)
		if l.name == "" && !strings.Contains(key, "file:") && !strings.Contains(key, "link:") {
			l.scan.outside++
		}
		return ok
	case line == "    dev: true":
		l.dev = true
	}
	return true
}

func (l *pnpmLock) flush() bool {
	ok := l.name == "" || l.scan.add(l.name, l.version, l.dev)
	l.name, l.version, l.dev = "", "", false
	return ok
}

// splitPnpmKey knows "/a/1.0.0_peer" (v5), "/a@1.0.0(peer@1)" (v6) and
// "a@1.0.0" (v9). Other keys are git or local packages and give "".
func splitPnpmKey(key, major string) (name, version string) {
	key, fromRegistry := strings.CutPrefix(key, "/")
	if major == "5" {
		slash := strings.LastIndex(key, "/")
		if !fromRegistry || slash < 0 {
			return "", ""
		}
		version, _, _ = strings.Cut(key[slash+1:], "_")
		return key[:slash], version
	}
	if major == "6" && !fromRegistry {
		return "", ""
	}
	key, _, _ = strings.Cut(key, "(")
	at := strings.Index(key[min(1, len(key)):], "@") + 1
	if at <= 0 || strings.Contains(key[at+1:], "/") {
		return "", ""
	}
	return key[:at], key[at+1:]
}
