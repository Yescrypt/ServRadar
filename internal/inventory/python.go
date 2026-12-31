package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/Yescrypt/servradar/internal/model"
)

const (
	maxSiteEntries  = 100_000
	maxMetadataHead = 64 << 10
	maxTOMLSize     = 5 << 20 // the TOML library holds the whole file in memory
	maxTOMLDepth    = 16
	maxTOMLDots     = 50_000
	stoppedPython   = "python: reading was stopped, the list is incomplete"
)

var (
	venvNames  = []string{"venv", ".venv", "env"}
	nameRuns   = regexp.MustCompile(`[-_.]+`)
	pinnedLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*===?\s*([^\s,;*=<>]+)$`)

	errTooComplex = errors.New("TOML is nested too deeply")
)

// normalizeName applies PEP 503, so that "Zope.Interface" and "zope_interface"
// are one package and match OSV.
func normalizeName(name string) string {
	return strings.ToLower(nameRuns.ReplaceAllString(name, "-"))
}

// readPython prefers an installed environment, then lock files, then pins.
func readPython(ctx context.Context, dir *os.Root) *Found {
	venvs := []string{}
	for _, name := range venvNames {
		if exists(dir, name+"/pyvenv.cfg") {
			venvs = append(venvs, name)
		}
	}
	markers := []string{"pyproject.toml", "requirements.txt", "manage.py", "poetry.lock", "uv.lock", "Pipfile.lock"}
	if len(venvs) == 0 && !slices.ContainsFunc(markers, func(name string) bool { return exists(dir, name) }) {
		return nil
	}

	env := newEnvReader()
	for _, name := range venvs {
		venv, err := dir.OpenRoot(name)
		if err != nil {
			env.unreadable = true
			continue
		}
		env.read(ctx, venv)
		venv.Close()
	}
	if env.found {
		return env.result(ctx)
	}

	warnings := env.warnings()
	for _, name := range []string{"poetry.lock", "uv.lock"} {
		content, changed, err := readFileUpTo(dir, name, maxTOMLSize)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		set := newPackageSet(ecosystemPyPI)
		if err == nil {
			err = parsePythonLock(content, set)
		}
		if err == nil {
			return set.found("python", model.SourceLock, changed, warnings...)
		}
		warnings = append(warnings, "python: "+name+" could not be read")
	}

	content, changed, err := readFile(dir, "requirements.txt")
	if err == nil {
		set := newPackageSet(ecosystemPyPI)
		warnings = append(warnings, parseRequirements(ctx, content, set)...)
		// Without a single pin the file tells us nothing about versions.
		if len(set.packages) > 0 || set.skipped > 0 {
			return set.found("python", model.SourceLock, changed, warnings...)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		warnings = append(warnings, "python: requirements.txt could not be read")
	}
	warnings = append(warnings, "python: versions are unknown, there is no environment, lock file or pinned requirements.txt")
	return newPackageSet(ecosystemPyPI).found("python", model.SourceNone, time.Time{}, warnings...)
}

// ReadPythonEnv reads the packages installed in a virtual environment or in a
// prefix such as /usr/local. It returns nil when there is no site-packages.
func ReadPythonEnv(ctx context.Context, env *os.Root) *Found {
	r := newEnvReader()
	r.read(ctx, env)
	if !r.found && !r.unreadable {
		return nil
	}
	if !r.found {
		return r.set.found("python", model.SourceNone, time.Time{}, r.warnings()...)
	}
	return r.result(ctx)
}

// envReader collects the packages of one or more environments.
type envReader struct {
	set        *packageSet
	changed    time.Time
	found      bool // a site-packages folder was listed
	unreadable bool
	incomplete bool
	broken     int
}

func newEnvReader() *envReader { return &envReader{set: newPackageSet(ecosystemPyPI)} }

func (r *envReader) result(ctx context.Context) *Found {
	warnings := r.warnings()
	if ctx.Err() != nil {
		warnings = append(warnings, stoppedPython)
	}
	return r.set.found("python", model.SourceInstalled, r.changed, warnings...)
}

func (r *envReader) warnings() []string {
	var warnings []string
	if r.unreadable {
		warnings = append(warnings, "python: site-packages could not be read")
	}
	if r.incomplete {
		warnings = append(warnings, "python: site-packages has too many entries, the list is incomplete")
	}
	if r.broken > 0 {
		warnings = append(warnings, fmt.Sprintf("python: %d installed packages have unreadable metadata", r.broken))
	}
	return warnings
}

// read looks for lib/python3.*/site-packages and the same under lib64.
func (r *envReader) read(ctx context.Context, env *os.Root) {
	var seen []os.FileInfo // lib64 is often a link to lib
	for _, lib := range []string{"lib", "lib64"} {
		versions, err := listFolder(env, lib, maxSiteEntries)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.unreadable = true
		}
		for _, version := range versions {
			if !strings.HasPrefix(version, "python3") {
				continue
			}
			site := lib + "/" + version + "/site-packages"
			info, err := env.Stat(site)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				r.unreadable = true
				continue
			}
			if slices.ContainsFunc(seen, func(old os.FileInfo) bool { return os.SameFile(old, info) }) {
				continue
			}
			seen = append(seen, info)
			r.readSite(ctx, env, site, info.ModTime())
		}
	}
}

func (r *envReader) readSite(ctx context.Context, env *os.Root, site string, changed time.Time) {
	names, err := listFolder(env, site, maxSiteEntries)
	if errors.Is(err, errTooMany) {
		r.incomplete = true
	} else if err != nil {
		r.unreadable = true
		return
	}
	r.found = true
	if changed.After(r.changed) {
		r.changed = changed
	}
	for _, name := range names {
		var file string
		switch {
		case strings.HasSuffix(name, ".dist-info"):
			file = site + "/" + name + "/METADATA"
		case strings.HasSuffix(name, ".egg-info"):
			file = site + "/" + name + "/PKG-INFO"
		default:
			continue
		}
		if ctx.Err() != nil {
			return
		}
		pkg, version := readMetadata(env, file)
		if pkg == "" || version == "" {
			r.broken++
		} else if !r.set.add(normalizeName(pkg), version, false) {
			return
		}
	}
}

// readMetadata returns empty strings when the file cannot be used. Only the
// headers are looked at: they end at the first empty line.
func readMetadata(env *os.Root, file string) (name, version string) {
	content, _, err := readFile(env, file)
	if err != nil {
		return "", ""
	}
	for line := range bytes.Lines(content[:min(len(content), maxMetadataHead)]) {
		text := strings.TrimRight(string(line), "\r\n")
		if text == "" {
			break
		}
		if value, ok := strings.CutPrefix(text, "Name:"); ok {
			name = strings.TrimSpace(value)
		} else if value, ok := strings.CutPrefix(text, "Version:"); ok {
			version = strings.TrimSpace(value)
		}
	}
	return name, version
}

// lockPackage is a [[package]] of poetry.lock or uv.lock.
type lockPackage struct {
	Name     string   `toml:"name"`
	Version  string   `toml:"version"`
	Category string   `toml:"category"` // old poetry
	Groups   []string `toml:"groups"`   // new poetry
	Source   struct {
		Type      string `toml:"type"`      // poetry
		Editable  string `toml:"editable"`  // uv
		Virtual   string `toml:"virtual"`   // uv
		Directory string `toml:"directory"` // uv
	} `toml:"source"`
}

func (p lockPackage) local() bool {
	return p.Source.Type == "directory" || p.Source.Editable != "" || p.Source.Virtual != "" || p.Source.Directory != ""
}

func (p lockPackage) dev() bool {
	return p.Category == "dev" || len(p.Groups) > 0 && !slices.Contains(p.Groups, "main")
}

func parsePythonLock(content []byte, set *packageSet) error {
	if tooComplex(content) {
		return errTooComplex
	}
	var lock struct {
		Package []lockPackage `toml:"package"`
	}
	if _, err := toml.Decode(string(content), &lock); err != nil {
		return err
	}
	for _, p := range lock.Package {
		if !p.local() && !set.add(normalizeName(p.Name), p.Version, p.dev()) {
			break
		}
	}
	return nil
}

// tooComplex guards the TOML library: deep nesting overflows the stack, which
// recover cannot catch, and long dotted keys cost quadratic memory. Real lock
// files stay far below the limit.
func tooComplex(content []byte) bool {
	depth, dots, lineDots := 0, 0, 0
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case '#':
			end := bytes.IndexByte(content[i:], '\n')
			if end < 0 {
				return false
			}
			i += end - 1
		case '"', '\'':
			i = stringEnd(content, i)
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		case '.':
			dots++
			lineDots++
		case '\n':
			lineDots = 0
		}
		if depth > maxTOMLDepth || lineDots > maxTOMLDepth || dots > maxTOMLDots {
			return true
		}
	}
	return false
}

// stringEnd returns the position of the last byte of the TOML string that starts
// at start. A one line string never reaches past its line.
func stringEnd(content []byte, start int) int {
	quote := content[start]
	delimiter := []byte{quote, quote, quote}
	multiline := bytes.HasPrefix(content[start:], delimiter)
	if !multiline {
		delimiter = delimiter[:1]
	}
	for i := start + len(delimiter); i < len(content); i++ {
		switch {
		case quote == '"' && content[i] == '\\':
			i++
		case bytes.HasPrefix(content[i:], delimiter):
			i += len(delimiter) - 1
			for multiline && i+1 < len(content) && content[i+1] == quote { // """a""""
				i++
			}
			return i
		case !multiline && content[i] == '\n':
			return i - 1
		}
	}
	return len(content)
}

// requirements counts what requirements.txt does not tell exactly.
type requirements struct {
	set      *packageSet
	unpinned int
	includes bool
}

// parseRequirements takes the exact pins and returns warnings for the rest.
func parseRequirements(ctx context.Context, content []byte, set *packageSet) []string {
	r := &requirements{set: set}
	var joined strings.Builder
	stopped := false
	for raw := range bytes.Lines(bytes.TrimPrefix(content, []byte("\ufeff"))) {
		if ctx.Err() != nil {
			stopped = true
			break
		}
		line := strings.TrimRight(string(raw), "\r\n")
		comment := strings.HasPrefix(strings.TrimSpace(line), "#")
		if before, ok := strings.CutSuffix(line, `\`); ok && !comment {
			joined.WriteString(before)
			continue
		}
		if !comment {
			joined.WriteString(line)
		}
		if !r.line(joined.String()) {
			break
		}
		joined.Reset()
	}
	if ctx.Err() == nil && !set.full {
		r.line(joined.String()) // the file ends with a backslash
	}

	var warnings []string
	if r.includes {
		warnings = append(warnings, "python: other files named in requirements.txt are not read")
	}
	if r.unpinned > 0 {
		warnings = append(warnings, fmt.Sprintf("python: %d packages without an exact version in requirements.txt", r.unpinned))
	}
	if stopped {
		warnings = append(warnings, stoppedPython)
	}
	return warnings
}

// line handles one logical line. It returns false when the set is full.
func (r *requirements) line(line string) bool {
	for i := range len(line) { // "#" starts a comment only after a space
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
			break
		}
	}
	line, _, _ = strings.Cut(line, ";") // environment marker
	line, _, _ = strings.Cut(line, " --")
	line = strings.TrimSpace(line)
	switch {
	case line == "" || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/"): // local path
	case strings.HasPrefix(line, "-r") || strings.HasPrefix(line, "--requirement") ||
		strings.HasPrefix(line, "-c") || strings.HasPrefix(line, "--constraint"):
		r.includes = true
	case strings.HasPrefix(line, "-"):
		if strings.Contains(line, "://") && (strings.HasPrefix(line, "-e") || strings.HasPrefix(line, "--editable")) {
			r.unpinned++
		}
	default:
		match := pinnedLine.FindStringSubmatch(line)
		if match == nil {
			r.unpinned++
			return true
		}
		return r.set.add(normalizeName(match[1]), match[3], false)
	}
	return true
}
