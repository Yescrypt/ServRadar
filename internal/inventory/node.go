// Node.js: what is installed is read from node_modules, because that is what
// really runs. A lock file only says what should be there, so it comes last.
// The lock file formats are parsed in node_lock.go.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/Yescrypt/servradar/internal/model"
)

const (
	maxModuleEntries = 100_000
	maxModuleDepth   = 20
	maxManifestSize  = 1 << 20
)

// errNoSource means that there is nothing to read, so no warning is needed.
var errNoSource = errors.New("no such source")

// nodeScan is one attempt to read the packages of a project.
type nodeScan struct {
	ctx      context.Context
	dir      *os.Root
	set      *packageSet
	warnings []string
}

type nodeSource struct {
	name   string // shown in the warning when the source is broken
	source string
	read   func(*nodeScan) (manifestAt time.Time, err error)
}

var nodeSources = []nodeSource{
	{"node_modules/.package-lock.json", model.SourceInstalled, lockReader("node_modules/.package-lock.json", parsePackageLock)},
	{"node_modules/.pnpm", model.SourceInstalled, (*nodeScan).pnpmFolders},
	{"node_modules", model.SourceInstalled, (*nodeScan).moduleFolders},
	{"package-lock.json", model.SourceLock, lockReader("package-lock.json", parsePackageLock)},
	{"yarn.lock", model.SourceLock, lockReader("yarn.lock", parseYarnLock)},
	{"pnpm-lock.yaml", model.SourceLock, lockReader("pnpm-lock.yaml", parsePnpmLock)},
}

// readNode returns nil when the folder is not a Node.js project.
func readNode(ctx context.Context, dir *os.Root) *Found {
	if !exists(dir, "package.json") && !exists(dir, "node_modules") {
		return nil
	}
	var warnings []string
	// A link that leads outside is reported once, not once for every source.
	_, err := dir.Stat("node_modules")
	noModules := err != nil
	if noModules && !errors.Is(err, fs.ErrNotExist) {
		warnings = append(warnings, "node: node_modules could not be read")
	}
	for _, source := range nodeSources {
		if noModules && source.source == model.SourceInstalled {
			continue
		}
		// A fresh set: nothing of a broken source may stay in the result.
		scan := &nodeScan{ctx: ctx, dir: dir, set: newPackageSet(ecosystemNPM), warnings: warnings}
		manifestAt, err := source.read(scan)
		if ctx.Err() != nil {
			used := source.source
			if len(scan.set.packages) == 0 {
				used = model.SourceNone
			}
			return scan.set.found("node", used, manifestAt, append(scan.warnings, "node: reading was stopped, the list is incomplete")...)
		}
		if err == nil {
			return scan.set.found("node", source.source, manifestAt, scan.warnings...)
		}
		warnings = scan.warnings
		if !errors.Is(err, errNoSource) {
			warnings = append(warnings, "node: "+source.name+" could not be read")
		}
	}
	warnings = append(warnings, "node: versions are unknown, no lock file and no node_modules")
	return newPackageSet(ecosystemNPM).found("node", model.SourceNone, time.Time{}, warnings...)
}

// lockReader reads one file and gives its content to a parser.
func lockReader(name string, parse func(*nodeScan, []byte) error) func(*nodeScan) (time.Time, error) {
	return func(s *nodeScan) (time.Time, error) {
		if !exists(s.dir, name) {
			return time.Time{}, errNoSource
		}
		content, changed, err := readFile(s.dir, name)
		if err != nil {
			return time.Time{}, err
		}
		return changed, parse(s, content)
	}
}

// add takes a package of a lock file or a folder name. Local, git and URL
// versions are not from the registry, so they are left out on purpose.
// It returns false when the set is full.
func (s *nodeScan) add(name, version string, dev bool) bool {
	if alias, ok := strings.CutPrefix(version, "npm:"); ok { // package-lock v1
		if at := strings.LastIndex(alias, "@"); at > 0 {
			name, version = alias[:at], alias[at+1:]
		}
	}
	if strings.Contains(version, ":") {
		return true
	}
	return s.set.add(name, version, dev)
}

func (s *nodeScan) modTime(name string) time.Time {
	info, err := s.dir.Stat(name)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// pnpmFolders reads names such as "@babel+core@7.0.0_peer@1.0.0".
func (s *nodeScan) pnpmFolders() (time.Time, error) {
	const folder = "node_modules/.pnpm"
	if !exists(s.dir, folder) {
		return time.Time{}, errNoSource
	}
	names, err := listFolder(s.dir, folder, maxModuleEntries)
	if errors.Is(err, errTooMany) {
		s.warnings = append(s.warnings, "node: node_modules is too large, the list is incomplete")
	} else if err != nil {
		return time.Time{}, err
	}
	for _, entry := range names {
		if s.ctx.Err() != nil {
			break
		}
		name, version, ok := splitPnpmFolder(entry)
		if ok && !s.add(name, version, false) {
			break
		}
	}
	if len(s.set.packages) == 0 {
		return time.Time{}, errNoSource
	}
	changed := s.modTime("node_modules")
	if inner := s.modTime(folder); inner.After(changed) {
		changed = inner
	}
	return changed, nil
}

func splitPnpmFolder(entry string) (name, version string, ok bool) {
	// The first "@" after the start: "_" may be part of a name, and peers that
	// follow the version have their own "@".
	at := strings.Index(entry[min(1, len(entry)):], "@") + 1
	if at <= 0 {
		return "", "", false // "node_modules", "lock.yaml", old git and file kinds
	}
	name, version = entry[:at], entry[at+1:]
	if end := strings.IndexAny(version, "_("); end >= 0 {
		version = version[:end]
	}
	for _, kind := range []string{"file+", "link+", "git+", "http+", "https+"} {
		if strings.HasPrefix(version, kind) {
			return "", "", false
		}
	}
	if strings.HasPrefix(name, "@") {
		name = strings.Replace(name, "+", "/", 1)
	}
	return name, version, true
}

// moduleWalk goes through the package.json files of node_modules.
type moduleWalk struct {
	*nodeScan
	left       int                // entries that may still be listed
	seen       map[[2]uint64]bool // package folders, so that links cannot loop
	incomplete bool
	unreadable bool
}

func (s *nodeScan) moduleFolders() (time.Time, error) {
	walk := &moduleWalk{nodeScan: s, left: maxModuleEntries, seen: map[[2]uint64]bool{}}
	err := walk.modules("node_modules", 1)
	if walk.incomplete {
		s.warnings = append(s.warnings, "node: node_modules is too large or too deep, the list is incomplete")
	}
	if walk.unreadable {
		s.warnings = append(s.warnings, "node: some packages in node_modules could not be read")
	}
	if err != nil {
		return time.Time{}, err
	}
	if len(s.set.packages) == 0 {
		return time.Time{}, errNoSource
	}
	return s.modTime("node_modules"), nil
}

// modules reads a node_modules folder or a "@scope" folder inside one.
func (w *moduleWalk) modules(folder string, depth int) error {
	if depth > maxModuleDepth {
		w.incomplete = true
		return nil
	}
	names, err := listFolder(w.dir, folder, w.left)
	if errors.Is(err, errTooMany) {
		w.incomplete = true
	} else if err != nil {
		return err
	}
	w.left -= len(names)
	for _, name := range names {
		if w.ctx.Err() != nil || w.set.full {
			break
		}
		child := folder + "/" + name
		switch {
		case strings.HasPrefix(name, "."): // .bin, .cache, .pnpm
		case strings.HasPrefix(name, "@") && path.Base(folder) == "node_modules":
			if w.modules(child, depth) != nil {
				w.unreadable = true
			}
		default:
			w.module(child, depth)
		}
	}
	return nil
}

func (w *moduleWalk) module(folder string, depth int) {
	info, err := w.dir.Stat(folder)
	if err != nil {
		w.unreadable = true // such as a link that leads outside
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok {
		return
	}
	id := [2]uint64{uint64(stat.Dev), stat.Ino}
	if w.seen[id] {
		return
	}
	w.seen[id] = true
	w.manifest(folder + "/package.json")
	if exists(w.dir, folder+"/node_modules") {
		if w.modules(folder+"/node_modules", depth+1) != nil {
			w.unreadable = true
		}
	}
}

func (w *moduleWalk) manifest(name string) {
	content, _, err := readFileUpTo(w.dir, name, maxManifestSize)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var manifest struct{ Name, Version string }
	if err != nil || json.Unmarshal(content, &manifest) != nil {
		w.unreadable = true
		return
	}
	w.set.add(manifest.Name, manifest.Version, false)
}
