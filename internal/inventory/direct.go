// Which packages does the project itself ask for? package.json and
// composer.json tell. The answer changes the advice for the owner, so it is
// only given when it is certain. No warning is needed when it is not.
package inventory

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// markIndirect marks the packages that the project itself does not want.
// wanted is nil when that is not known.
func markIndirect(packages []model.Package, wanted map[string]bool) {
	if wanted == nil {
		return
	}
	for i := range packages {
		packages[i].Indirect = !wanted[packages[i].Name]
	}
}

// wantedByNode returns nil for a monorepo: its other parts have a package.json
// of their own, but share node_modules.
func wantedByNode(dir *os.Root) map[string]bool {
	if exists(dir, "pnpm-workspace.yaml") {
		return nil
	}
	wanted := map[string]bool{}
	ok := readWanted(dir, "package.json", func(name, version string) bool {
		if alias, found := strings.CutPrefix(version, "npm:"); found { // "x": "npm:real@1"
			name, version = alias, ""
			if at := strings.LastIndex(alias, "@"); at > 0 {
				name, version = alias[:at], alias[at+1:]
			}
		}
		wanted[name] = true
		// From a folder, git or a web address: that package can have any name.
		return !strings.ContainsAny(version, ":/")
	}, "dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
	if !ok {
		return nil
	}
	return wanted
}

func wantedByPHP(dir *os.Root) map[string]bool {
	wanted := map[string]bool{}
	ok := readWanted(dir, "composer.json", func(name, _ string) bool {
		wanted[strings.ToLower(name)] = true
		return true
	}, "require", "require-dev")
	if !ok {
		return nil
	}
	return wanted
}

// readWanted calls add for every package in the sections of a manifest. It
// returns false when the file does not tell for certain, or when add does.
// The keys are read one by one, because json.Unmarshal takes "Dependencies"
// for "dependencies" and could replace the real list by a wrong one.
func readWanted(dir *os.Root, file string, add func(name, version string) bool, sections ...string) bool {
	content, _, err := readFileUpTo(dir, file, maxManifestSize)
	if err != nil || !json.Valid(content) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	err = readObject(decoder, func(key string) error {
		if key == "workspaces" { // a monorepo
			return errFormat
		}
		if !slices.Contains(sections, key) {
			return skipValue(decoder)
		}
		var packages map[string]string
		if err := decoder.Decode(&packages); err != nil {
			return err
		}
		for name, version := range packages {
			if !add(name, version) {
				return errFormat
			}
		}
		return nil
	})
	return err == nil
}
