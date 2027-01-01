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

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	maxSiteEntries  = 100_000
	maxMetadataHead = 64 << 10
	stoppedPython   = "python: reading was stopped, the list is incomplete"
)

var (
	venvNames  = []string{"venv", ".venv", "env"}
	nameRuns   = regexp.MustCompile(`[-_.]+`)
	pinnedLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*===?\s*([^\s,;*=<>]+)$`)
)

// normalizeName applies PEP 503, so that "Zope.Interface" and "zope_interface"
// are one package and match OSV.
func normalizeName(name string) string {
	if len(name) > maxNameLength {
		return name // it is refused later; replacing in 50 MB would need too much memory
	}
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
	markers := []string{"pyproject.toml", "requirements.txt", "manage.py", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock"}
	if len(venvs) == 0 && !slices.ContainsFunc(markers, func(name string) bool { return exists(dir, name) }) {
		return nil
	}

	env := newEnvReader()
	for _, name := range venvs {
		venv, err := dir.OpenRoot(name + "/.") // the "/." refuses a FIFO, which would block us
		if err != nil {
			env.unreadable = true
			continue
		}
		env.read(ctx, venv)
		venv.Close()
	}
	installed := env.result(ctx)
	if env.found && (Useful(installed) || ctx.Err() != nil) {
		return installed
	}

	warnings := env.warnings()
	if env.found {
		warnings = append(warnings, "python: the environment in the project has no packages except its own tools")
	}
	var empty *Found
	for _, name := range []string{"poetry.lock", "uv.lock"} {
		content, changed, err := readFile(dir, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		set := newPackageSet(ecosystemPyPI)
		if err == nil {
			err = parsePythonLock(ctx, content, set)
		}
		if ctx.Err() != nil {
			return set.found("python", model.SourceLock, changed, append(warnings, stoppedPython)...)
		}
		if err == nil && len(set.packages) == 0 && set.skipped == 0 {
			empty = set.found("python", model.SourceLock, changed, warnings...)
			continue // the packages may be pinned in another file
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
	} else if empty != nil && !env.found {
		return empty // a new project that needs nothing yet
	}
	if env.found && len(installed.Packages) > 0 {
		installed.Warnings = warnings
		return installed
	}
	warnings = append(warnings, "python: versions are unknown, there is no environment, lock file or pinned requirements.txt")
	return newPackageSet(ecosystemPyPI).found("python", model.SourceNone, time.Time{}, warnings...)
}

// Useful is false for a Python environment with nothing but the tools that every
// fresh one has. The project's packages are somewhere else then, and "all is
// well with pip" would hide that.
func Useful(env *Found) bool {
	return env != nil && env.Source == model.SourceInstalled &&
		slices.ContainsFunc(env.Packages, func(p model.Package) bool {
			return p.Name != "pip" && p.Name != "setuptools" && p.Name != "wheel"
		})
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
		case strings.HasSuffix(name, ".egg"): // "setup.py install"; a zipped one cannot be read and counts as broken
			file = site + "/" + name + "/EGG-INFO/PKG-INFO"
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
	name, version string
	dev, local    bool
}

// parsePythonLock reads both formats line by line, as programs write them. A
// TOML library needs more memory for a hostile 5 MB file than the collector has.
func parsePythonLock(ctx context.Context, content []byte, set *packageSet) error {
	known := false
	section := ""
	var p lockPackage
	flush := func() bool {
		ok := p.name == "" || p.local || set.add(normalizeName(p.name), p.version, p.dev)
		p = lockPackage{}
		return ok
	}
	for raw := range bytes.Lines(content) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if strings.HasPrefix(line, "[") {
			section = line
			if line == "[[package]]" {
				known = true
				if !flush() {
					return nil
				}
			}
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch section {
		case "": // the head of uv.lock, or a poetry.lock without packages
			known = known || key == "version" || key == "package" && value == "[]"
		case "[[package]]":
			p.set(key, value)
		case "[package.source]": // poetry
			p.local = p.local || key == "type" && value == `"directory"`
		}
	}
	if !known {
		return errFormat
	}
	flush()
	return nil
}

func (p *lockPackage) set(key, value string) {
	switch key {
	case "name":
		p.name = strings.Trim(value, `"`)
	case "version":
		p.version = strings.Trim(value, `"`)
	case "category": // old poetry
		p.dev = value == `"dev"`
	case "groups": // new poetry
		p.dev = strings.Contains(value, `"`) && !strings.Contains(value, `"main"`)
	case "source": // uv
		kind := strings.TrimSpace(strings.TrimPrefix(value, "{"))
		p.local = strings.HasPrefix(kind, "editable") || strings.HasPrefix(kind, "virtual") || strings.HasPrefix(kind, "directory")
	}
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
