package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const composerInstalled = "vendor/composer/installed.json"

var (
	errFull      = errors.New("too many packages")
	errWrongJSON = errors.New("unexpected JSON structure")
)

// readPHP prefers what is installed in vendor over what composer.lock promises.
func readPHP(ctx context.Context, dir *os.Root) *Found {
	if !exists(dir, "composer.json") && !exists(dir, "composer.lock") && !exists(dir, composerInstalled) {
		return nil
	}
	found := readPHPPackages(ctx, dir)
	markIndirect(found.Packages, wantedByPHP(dir))
	return found
}

func readPHPPackages(ctx context.Context, dir *os.Root) *Found {
	sources := []struct {
		file, source string
		parse        func(context.Context, []byte, *packageSet) error
	}{
		{composerInstalled, model.SourceInstalled, parseInstalled},
		{"composer.lock", model.SourceLock, parseComposerLock},
	}
	var warnings, notes []string
	for _, s := range sources {
		content, changed, err := readFile(dir, s.file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		// A new set each time: nothing from a broken file may remain.
		set := newPackageSet(ecosystemPackagist)
		if err == nil {
			err = s.parse(ctx, content, set)
		}
		if ctx.Err() != nil {
			return set.found("php", s.source, changed, append(warnings, "php: reading was stopped, the list is incomplete")...)
		}
		if err == nil && s.file == composerInstalled {
			unknown, known := addUnlisted(ctx, dir, set)
			warnings, notes = append(warnings, unknown...), append(notes, known...)
		}
		if err == nil || set.full {
			found := set.found("php", s.source, changed, warnings...)
			found.Notes = notes
			return found
		}
		// The parser's error could quote the file, so the text is fixed.
		warnings = append(warnings, "php: "+s.file+" could not be read")
	}
	warnings = append(warnings, "php: versions are unknown, there is no usable composer.lock or "+composerInstalled)
	return newPackageSet(ecosystemPackagist).found("php", model.SourceNone, time.Time{}, warnings...)
}

// addUnlisted looks for packages in vendor that installed.json does not name.
// An empty or old list would hide them. Their folders do not tell the version,
// so it is taken from composer.lock. When that names all of them, only a note
// is needed.
func addUnlisted(ctx context.Context, dir *os.Root, set *packageSet) (warnings, notes []string) {
	if ctx.Err() != nil || set.full || !hasUnlisted(ctx, dir, set.listed) {
		return nil, nil
	}
	const problem = "php: vendor contains packages that its installed.json does not list"
	locked := newPackageSet(ecosystemPackagist)
	content, _, err := readFile(dir, "composer.lock")
	if err != nil || parseComposerLock(ctx, content, locked) != nil {
		return []string{problem + ", their versions are unknown"}, nil
	}
	for key, dev := range locked.packages {
		if !set.listed[key.name] {
			set.add(key.name, key.version, dev)
		}
	}
	set.skipped += locked.skipped
	maps.Copy(set.listed, locked.listed)
	if hasUnlisted(ctx, dir, set.listed) {
		return []string{problem + ", the versions of some are unknown"}, nil
	}
	return nil, []string{problem + ", composer.lock was used for them"}
}

func hasUnlisted(ctx context.Context, dir *os.Root, listed map[string]bool) bool {
	left := maxModuleEntries
	owners, err := listFolder(dir, "vendor", left)
	if errors.Is(err, errTooMany) {
		return true
	}
	for _, owner := range owners {
		names, err := listFolder(dir, "vendor/"+owner, left)
		if errors.Is(err, errTooMany) {
			return true
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return true // such as a link that leads outside
		}
		left -= len(names)
		for _, name := range names {
			if ctx.Err() != nil {
				return false
			}
			folder := "vendor/" + owner + "/" + name
			info, err := dir.Lstat(folder)
			if err == nil && info.IsDir() && !listed[strings.ToLower(owner+"/"+name)] && exists(dir, folder+"/composer.json") {
				return true
			}
		}
	}
	return false
}

// parseInstalled reads installed.json: an object since Composer 2, a list before.
func parseInstalled(ctx context.Context, content []byte, set *packageSet) error {
	dec, err := jsonDecoder(content)
	if err != nil {
		return err
	}
	first, err := dec.Token()
	if err != nil {
		return err
	}
	if first == json.Delim('[') {
		return addComposer(ctx, dec, set, func(string) bool { return false })
	}
	if first != json.Delim('{') {
		return errWrongJSON
	}
	// The dev names may come after the packages, so they are read in a first pass.
	devNames, err := readDevNames(ctx, content)
	if err != nil {
		return err
	}
	listed := false
	err = jsonObject(dec, func(key string) error {
		if key != "packages" {
			return skipValue(dec)
		}
		listed = true
		if err := openJSON(dec, '['); err != nil {
			return err
		}
		return addComposer(ctx, dec, set, func(name string) bool { return devNames[name] })
	})
	if err == nil && !listed {
		return errWrongJSON
	}
	return err
}

func readDevNames(ctx context.Context, content []byte) (map[string]bool, error) {
	names := map[string]bool{}
	dec, err := jsonDecoder(content)
	if err != nil {
		return nil, err
	}
	if err := openJSON(dec, '{'); err != nil {
		return nil, err
	}
	err = jsonObject(dec, func(key string) error {
		if key != "dev-package-names" {
			return skipValue(dec)
		}
		if err := openJSON(dec, '['); err != nil {
			return err
		}
		return jsonList(ctx, dec, func() error {
			var name string
			err := dec.Decode(&name)
			if len(names) < maxPackages {
				names[strings.ToLower(name)] = true
			}
			return err
		})
	})
	return names, err
}

func parseComposerLock(ctx context.Context, content []byte, set *packageSet) error {
	dec, err := jsonDecoder(content)
	if err != nil {
		return err
	}
	if err := openJSON(dec, '{'); err != nil {
		return err
	}
	listed := false
	err = jsonObject(dec, func(key string) error {
		if key != "packages" && key != "packages-dev" {
			return skipValue(dec)
		}
		listed = listed || key == "packages"
		if err := openJSON(dec, '['); err != nil {
			return err
		}
		return addComposer(ctx, dec, set, func(string) bool { return key == "packages-dev" })
	})
	if err == nil && !listed {
		return errWrongJSON
	}
	return err
}

// addComposer adds the entries of a package list whose "[" is already read.
func addComposer(ctx context.Context, dec *json.Decoder, set *packageSet, isDev func(string) bool) error {
	return jsonList(ctx, dec, func() error {
		var entry struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Dist    struct {
				Type string `json:"type"`
			} `json:"dist"`
		}
		if err := dec.Decode(&entry); err != nil {
			return err
		}
		name, version := strings.ToLower(entry.Name), entry.Version
		if len(set.listed) < maxPackages {
			set.listed[name] = true
		}
		if entry.Dist.Type == "path" { // a local folder, not a published package
			return nil
		}
		if len(version) > 1 && version[0] == 'v' && version[1] >= '0' && version[1] <= '9' {
			version = version[1:]
		}
		if !set.add(name, version, isDev(name)) {
			return errFull
		}
		return nil
	})
}

func openJSON(dec *json.Decoder, want json.Delim) error {
	token, err := dec.Token()
	if err == nil && token != want {
		err = errWrongJSON
	}
	return err
}

// jsonObject calls visit for every key of an object whose "{" is already read.
// visit must consume the value.
func jsonObject(dec *json.Decoder, visit func(key string) error) error {
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errWrongJSON
		}
		if err := visit(key); err != nil {
			return err
		}
	}
	_, err := dec.Token() // fails when the file is cut off
	return err
}

// jsonList calls each for every element of a list whose "[" is already read.
func jsonList(ctx context.Context, dec *json.Decoder, each func() error) error {
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := each(); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}
