package checks

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestChecksAreIndependent(t *testing.T) {
	defer func(old time.Duration) { checkTime = old }(checkTime)
	checkTime = 20 * time.Millisecond
	fine := func(kind string, severity model.Severity) Check {
		return Check{Name: kind, Kinds: []string{kind}, Run: func(context.Context) (Result, error) {
			return Result{Findings: []model.Finding{finding(kind, severity, "x")}, Notes: []assess.Note{{Code: kind}},
				Covers: func(f model.Finding) bool { return f.Subject != "hidden" }}, nil
		}}
	}
	bad := func(name string, run func(ctx context.Context) (Result, error)) Check {
		return Check{Name: name, Kinds: []string{name}, Run: run}
	}
	report, err := Run(t.Context(), []Check{
		fine("a", model.Yellow),
		bad("panic", func(context.Context) (Result, error) { var m map[string]int; m["a"] = 1; return Result{}, nil }),
		bad("error", func(context.Context) (Result, error) { return Result{}, errors.New("no") }),
		bad("slow", func(ctx context.Context) (Result, error) { <-ctx.Done(); return Result{}, nil }),
		fine("b", model.Red),
	})
	if err != nil {
		t.Fatal(err)
	}
	codes := []string{}
	for _, note := range report.Notes {
		codes = append(codes, note.Code)
	}
	if want := []string{"a", "check_failed_panic", "check_failed_error", "check_failed_slow", "b"}; !slices.Equal(codes, want) {
		t.Errorf("notes %v, want %v", codes, want)
	}
	if len(report.Findings) != 2 || report.Findings[0].Kind != "b" {
		t.Errorf("findings %+v", report.Findings)
	}
	for f, want := range map[[2]string]bool{{"a", "x"}: true, {"a", "hidden"}: false, {"panic", "x"}: false,
		{"error", "x"}: false, {"slow", "x"}: false, {"package", "x"}: false} {
		if got := report.Covers(model.Finding{Kind: f[0], Subject: f[1]}); got != want {
			t.Errorf("Covers(%v) = %v", f, got)
		}
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Run(stopped, []Check{fine("a", model.Red)}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
