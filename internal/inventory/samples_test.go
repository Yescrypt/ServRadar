package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The samples were made with the real tools, and expected.txt is what the tool
// itself lists. See testdata/projects/README.md.
func TestRealSamples(t *testing.T) {
	lists, err := filepath.Glob("../../testdata/projects/*/expected.txt")
	if err != nil || len(lists) < 8 {
		t.Fatalf("only %d samples found, %v", len(lists), err)
	}
	for _, list := range lists {
		folder := filepath.Dir(list)
		t.Run(filepath.Base(folder), func(t *testing.T) {
			content, err := os.ReadFile(list)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := os.OpenRoot(folder)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			want := strings.Split(strings.TrimSpace(string(content)), "\n")
			got := sampleLines(t, Read(t.Context(), dir))
			for _, line := range want {
				if !slices.Contains(got, line) {
					t.Errorf("missing: %s", line)
				}
			}
			for _, line := range got {
				if !slices.Contains(want, line) {
					t.Errorf("not in the tool's list: %s", line)
				}
			}
		})
	}
}

func sampleLines(t *testing.T, all []Found) []string {
	t.Helper()
	var lines []string
	for _, found := range all {
		if len(found.Warnings)+len(found.Notes) > 0 || found.Incomplete() {
			t.Errorf("%s: warnings %q, notes %q", found.Stack, found.Warnings, found.Notes)
		}
		if found.ManifestAt.IsZero() {
			t.Errorf("%s: no change time", found.Stack)
		}
		for _, p := range found.Packages {
			lines = append(lines, p.Name+" "+p.Version)
		}
	}
	return lines
}
