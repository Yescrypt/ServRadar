// Package inventory finds out which package versions a project really has.
// It only reads files: npm, composer, pip and the project itself are never run.
// The folder may belong to an attacker while the reader is root, so all file
// access goes through read.go and all names through packageSet.
package inventory

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/Yescrypt/servradar/internal/model"
)

// Found is what one technology of a project folder uses.
type Found struct {
	Stack      string // "node", "php", "python"
	Source     string // model.SourceInstalled, SourceLock or SourceNone
	Packages   []model.Package
	ManifestAt time.Time // change time of the file that was used
	// Warnings tell why packages may be missing in the list, Notes everything
	// else that the owner should know. Both are without any file content.
	Warnings []string
	Notes    []string
}

// Incomplete tells whether packages may be missing in the list.
func (f *Found) Incomplete() bool {
	return f.Source == model.SourceNone || len(f.Warnings) > 0
}

// reader returns nil when the folder does not use its technology.
type reader func(ctx context.Context, dir *os.Root) *Found

// Read returns one entry for every technology found in the folder itself.
// Folders below it are not searched for other projects.
func Read(ctx context.Context, dir *os.Root) []Found {
	return readAll(ctx, dir, map[string]reader{"node": readNode, "php": readPHP, "python": readPython})
}

func readAll(ctx context.Context, dir *os.Root, readers map[string]reader) []Found {
	all := []Found{}
	for _, stack := range []string{"node", "php", "python"} {
		if found := readSafely(ctx, dir, stack, readers[stack]); found != nil {
			all = append(all, *found)
		}
	}
	return all
}

// readSafely keeps a file that breaks one reader from stopping the scan.
func readSafely(ctx context.Context, dir *os.Root, stack string, read reader) (found *Found) {
	defer func() {
		if value := recover(); value != nil {
			// Only the type: the value could quote the file.
			warning := fmt.Sprintf("%s: reader failed (%T)", stack, value)
			found = &Found{Stack: stack, Packages: []model.Package{}, Warnings: []string{warning}}
		}
	}()
	return read(ctx, dir)
}
