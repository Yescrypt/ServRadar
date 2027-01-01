// Package checks looks at the server itself and not at the projects: system
// packages, dates of support, open ports, SSH and files that a web server gives
// to everybody. Every check works alone. When one fails, the others still run,
// and what it found earlier stays open, because nobody looked again.
package checks

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The kinds of findings. Every kind belongs to one check only, see Report.Covers.
const (
	KindOS           = "os"          // updates that wait, and an old list of packages
	KindAutoUpdate   = "auto_update" // automatic updates are off or do not run
	KindReboot       = "reboot"
	KindRestart      = "restart"
	KindEOL          = "eol"
	KindPort         = "port"
	KindSSH          = "ssh"
	KindSecretFile   = "secret_file"
	KindDisk         = "disk"
	KindCertificate  = "certificate"
	KindServerQalqon = "serverqalqon" // this program itself has a known hole
)

// A variable so that a test can make it small.
var checkTime = 10 * time.Minute

// Check is one independent part.
type Check struct {
	Name  string   // used in the note when it fails
	Kinds []string // of its findings
	Run   func(ctx context.Context) (Result, error)
}

// Result of one check.
type Result struct {
	Findings []model.Finding
	Notes    []assess.Note // what could not be checked
	// Covers tells whether an older finding of this check would have been found
	// again. Nil means yes for all of them.
	Covers func(model.Finding) bool
}

// Report is the result of all checks.
type Report struct {
	Findings []model.Finding
	Notes    []assess.Note
	covers   map[string]func(model.Finding) bool // by kind, only of checks that worked
}

// Run does one check after the other. The error is only for a cancelled ctx.
func Run(ctx context.Context, all []Check) (*Report, error) {
	report := &Report{Findings: []model.Finding{}, Notes: []assess.Note{}, covers: map[string]func(model.Finding) bool{}}
	for _, check := range all {
		result, err := runOne(ctx, check)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			slog.Error("a check failed", "check", check.Name, "error", err)
			report.Notes = append(report.Notes, assess.Note{Code: "check_failed_" + check.Name})
			continue
		}
		if result.Covers == nil {
			result.Covers = func(model.Finding) bool { return true }
		}
		for _, kind := range check.Kinds {
			report.covers[kind] = result.Covers
		}
		report.Findings = append(report.Findings, result.Findings...)
		report.Notes = append(report.Notes, result.Notes...)
	}
	slices.SortStableFunc(report.Findings, func(a, b model.Finding) int {
		return cmp.Or(b.Severity.Rank()-a.Severity.Rank(), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Subject, b.Subject))
	})
	return report, nil
}

// runOne turns a panic into an error: a strange file or answer must not stop
// the other checks. The value can contain what was read, so it is not logged.
func runOne(ctx context.Context, check Check) (result Result, err error) {
	defer func() {
		if value := recover(); value != nil {
			result, err = Result{}, fmt.Errorf("panic (%T)", value)
		}
	}()
	limited, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	result, err = check.Run(limited)
	if err == nil {
		err = limited.Err() // a list that was cut must not look complete
	}
	return result, err
}

// Covers is like assess.Report.Covers, for the findings of this package.
func (r *Report) Covers(f model.Finding) bool {
	covers, ok := r.covers[f.Kind]
	return ok && covers(f)
}

// finding makes a finding that belongs to the server and to no project.
func finding(kind string, severity model.Severity, subject string, reasons ...string) model.Finding {
	return model.Finding{Fingerprint: model.Fingerprint(kind, "", subject), Kind: kind, Severity: severity,
		Subject: subject, Reasons: reasons, VulnIDs: []string{}, Fixes: []model.Fix{}}
}
