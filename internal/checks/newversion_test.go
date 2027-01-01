package checks

import (
	"context"
	"errors"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestNewVersion(t *testing.T) {
	releases := []feeds.OwnRelease{{Version: "0.10.0"}, {Version: "0.2.1", Security: true}, {Version: "0.2.0"}}
	for _, test := range []struct {
		current, newest string
		finding         bool
	}{
		{"0.10.0", "", false}, {"0.11.0", "", false},
		{"0.2.1", "0.10.0", false}, // the hole is closed here
		{"0.2.0", "0.10.0", true},  // although the newest one is an ordinary release
		{"dev", "", false},
	} {
		newest := ""
		report, err := Run(t.Context(), []Check{NewVersion(test.current, func(context.Context) ([]feeds.OwnRelease, error) { return releases, nil }, &newest)})
		if err != nil || newest != test.newest || (len(report.Findings) == 1) != test.finding {
			t.Errorf("%s: %q %+v %v", test.current, newest, report.Findings, err)
		}
		if test.finding && (report.Findings[0].Severity != model.Red || report.Findings[0].Target != "0.10.0") {
			t.Error(report.Findings[0])
		}
		if !report.Covers(model.Finding{Kind: KindServerQalqon}) {
			t.Error("an old finding would stay open after the update")
		}
	}
	newest := ""
	report, err := Run(t.Context(), []Check{NewVersion("0.1.0", func(context.Context) ([]feeds.OwnRelease, error) { return nil, errors.New("x") }, &newest)})
	if err != nil || report.Covers(model.Finding{Kind: KindServerQalqon}) || len(report.Notes) != 1 {
		t.Error("a failed check must not solve anything", report, err)
	}
}
