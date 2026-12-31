package assess

import (
	"strings"
	"testing"
)

func TestScore(t *testing.T) {
	tests := []struct {
		text   string
		score  float64
		remote bool
	}{
		// CVE-2021-44228 (Log4Shell)
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, true},
		// The environmental formula of 3.1 would give 8.9 and 9.1 here. Official scores of GitHub advisories.
		{"CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 8.8, false},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", 9.0, true},
		// CVE-2025-29927 (Next.js middleware)
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, true},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, false},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, false},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, false},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, false},
		{"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0, false},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, true},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, false},
		{"CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/E:P/RL:O/MAV:L", 9.8, true},
	}
	for _, test := range tests {
		v, ok := parseCVSS(test.text)
		if !ok {
			t.Errorf("%q: not parsed", test.text)
			continue
		}
		score, ok := v.score()
		if !ok || score != test.score {
			t.Errorf("%q: score = %v, %v, want %v", test.text, score, ok, test.score)
		}
		if v.remote() != test.remote {
			t.Errorf("%q: remote = %v", test.text, v.remote())
		}
	}
}

func TestCVSS4(t *testing.T) {
	tests := map[string]bool{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": true,
		"CVSS:4.0/AV:N/PR:N/UI:P":         false,
		"CVSS:4.0/AV:N/PR:L/UI:N":         false,
		"CVSS:4.0/UI:N/PR:N/AV:N":         true,
		"CVSS:4.0/AV:L/PR:N/UI:A":         false,
		"CVSS:4.0/AV:N/PR:N/UI:N/U:Amber": true,
	}
	for text, remote := range tests {
		v, ok := parseCVSS(text)
		if !ok || v.remote() != remote {
			t.Errorf("%q: parsed %v, remote %v, want %v", text, ok, v.remote(), remote)
		}
		if _, ok := v.score(); ok {
			t.Errorf("%q: 4.0 must have no score", text)
		}
	}
}

func TestBadVectors(t *testing.T) {
	base := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	tests := []string{
		"", "AV:N/AC:L", "CVSS:2.0/AV:N", "CVSS:3.1",
		strings.TrimSuffix(base, "/A:H"), // missing
		base + "/A:H",                    // twice
		base + "/XX:Y",                   // unknown
		base + "/",                       // empty field
		base + "/E",
		strings.Replace(base, "AV:N", "AV:Z", 1),
		base + strings.Repeat("/E:P", 200), // too long
		"CVSS:4.0/AV:N/PR:N",
		"CVSS:4.0/AV:N/PR:N/UI:R",
		"CVSS:4.0/AV:N/AV:N/PR:N/UI:N",
		"CVSS:4.0/AV:N/PR:N/UI:N/broken",
		"CVSS:4.0/AV:N/PR:N/UI:N/a:b:c",
	}
	for _, text := range tests {
		if _, ok := parseCVSS(text); ok {
			t.Errorf("%q parsed, want false", text)
		}
	}
}

func TestRoundUp(t *testing.T) {
	// The examples of appendix A: a floating point leftover must not round up.
	for _, round := range []func(float64) float64{roundUp30, roundUp31} {
		if got := round(4.000000000001); got != 4.0 {
			t.Errorf("round(4.000000000001) = %v", got)
		}
		if got := round(4.02); got != 4.1 {
			t.Errorf("round(4.02) = %v", got)
		}
	}
}

func FuzzParseCVSS(f *testing.F) {
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
	f.Add("CVSS:4.0/AV:N/PR:N/UI:N")
	f.Fuzz(func(t *testing.T, text string) {
		v, ok := parseCVSS(text)
		if !ok {
			return
		}
		if score, _ := v.score(); score < 0 || score > 10 {
			t.Errorf("%q: score %v", text, score)
		}
	})
}
