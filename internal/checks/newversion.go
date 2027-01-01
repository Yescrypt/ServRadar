package checks

import (
	"context"
	"strconv"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	SubjectServerQalqon   = "serverqalqon"
	ReasonSecurityRelease = "security_release"
)

// NewVersion looks for a newer ServerQalqon and writes it into newest. A release
// that closes a hole is a finding. This program never updates itself.
func NewVersion(current string, ask func(context.Context) ([]feeds.OwnRelease, error), newest *string) Check {
	return Check{Name: "new_version", Kinds: []string{KindServerQalqon}, Run: func(ctx context.Context) (Result, error) {
		if _, ok := versionNumbers(current); !ok {
			return Result{}, nil // built by hand, it has no place in the list
		}
		releases, err := ask(ctx)
		if err != nil {
			return Result{}, err
		}
		latest, security := current, false
		for _, r := range releases {
			if newer(r.Version, current) {
				security = security || r.Security // also when a later one is not about security
			}
			if newer(r.Version, latest) {
				latest = r.Version
			}
		}
		if latest == current {
			return Result{}, nil
		}
		*newest = latest
		if !security {
			return Result{}, nil
		}
		f := finding(KindServerQalqon, model.Red, SubjectServerQalqon, ReasonSecurityRelease)
		f.Current, f.Target = current, latest
		return Result{Findings: []model.Finding{f}}, nil
	}}
}

func newer(a, b string) bool {
	left, okLeft := versionNumbers(a)
	right, okRight := versionNumbers(b)
	if !okLeft || !okRight {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return left[i] > right[i]
		}
	}
	return false
}

// versionNumbers reads a version of this program: always three numbers.
func versionNumbers(version string) (parsed [3]int, ok bool) {
	parts := strings.Split(version, ".")
	if len(parts) != len(parsed) {
		return parsed, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return parsed, false
		}
		parsed[i] = n
	}
	return parsed, true
}
