package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestESM(t *testing.T) {
	real, err := os.ReadFile("../../testdata/system/ubuntu-24.04/pro-status.json")
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string][2]bool{
		string(real): {false, true},
		`{"attached":true,"services":[{"name":"esm-infra","status":"enabled"}]}`:                                         {true, true},
		`{"attached":true,"services":[{"name":"esm-infra","status":"disabled"},{"name":"esm-apps","status":"enabled"}]}`: {false, true},
		`{"attached":false,"services":[{"name":"esm-infra","status":"enabled"}]}`:                                        {false, true},
		`{}`: {false, false}, strings.Repeat("x", 10): {false, false},
	} {
		name := filepath.Join(t.TempDir(), "status.json")
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if enabled, known := readESM(name); enabled != want[0] || known != want[1] {
			t.Errorf("%.80s: %v %v", text, enabled, known)
		}
	}
	if _, known := readESM("/nonexistent"); known {
		t.Error("a missing file is unknown")
	}
}
