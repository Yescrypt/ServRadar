// What apt prints: the simulated upgrade, and from which repository every
// installed version comes. Only the formats of the samples in testdata/system
// are understood, anything cut or strange is an error.
package checks

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// Inst name [old] (new Label:version/suite, Label:version [arch]) more
	instLine    = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*?) ?\[[^\]]*\]\)`)
	summaryLine = regexp.MustCompile(`(?m)^(\d+) upgraded, (\d+) newly installed, .* not upgraded\.$`)
	// Never starts with "-", so it cannot be read as an option.
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9-]{1,30})?$`)
)

const originBatch = 200 // names in one call of apt-cache

// upgrade is one Inst line.
type upgrade struct {
	name, old, new string // old is empty for a new package
	repos          []aptRepo
}

type aptRepo struct{ label, suite string }

// distroLabel tells whether Ubuntu or Debian made the repository.
func distroLabel(label string) bool {
	return label == "Ubuntu" || label == "Debian" || label == "Debian-Security" ||
		label == "Debian Backports" || strings.HasPrefix(label, "UbuntuESM")
}

// parseSimulation reads "apt-get -s dist-upgrade". kept has the names of the
// packages that are held back.
func parseSimulation(output string) (upgrades []upgrade, kept []string, err error) {
	broken := errors.New("unexpected output of apt-get")
	summary := summaryLine.FindStringSubmatch(output)
	if summary == nil {
		return nil, nil, broken
	}
	inKept := false
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\n")
		if inKept && strings.HasPrefix(line, "  ") {
			kept = append(kept, strings.Fields(line)...)
			continue
		}
		inKept = line == "The following packages have been kept back:"
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		part := instLine.FindStringSubmatch(line)
		if part == nil {
			return nil, nil, broken
		}
		u := upgrade{name: part[1], old: part[2], new: part[3]}
		for _, text := range strings.Split(part[4], ", ") {
			label, rest, _ := strings.Cut(text, ":")
			_, suite, _ := strings.Cut(rest, "/")
			u.repos = append(u.repos, aptRepo{label, suite})
		}
		upgrades = append(upgrades, u)
	}
	// The summary comes before the Inst lines, so it shows a cut list.
	upgraded, _ := strconv.Atoi(summary[1])
	added, _ := strconv.Atoi(summary[2])
	if len(upgrades) < upgraded+added {
		return nil, nil, broken
	}
	return upgrades, kept, nil
}

// ReadOrigins is the Origins of this server.
func ReadOrigins(ctx context.Context, names []string) (map[string]Origin, error) {
	return thisMachine.readOrigins(ctx, names)
}

func (m machine) readOrigins(ctx context.Context, names []string) (map[string]Origin, error) {
	output, err := m.run(ctx, "/usr/bin/apt-cache", "policy")
	if err != nil {
		return nil, err
	}
	labels, err := parseRepositories(string(output))
	if err != nil {
		return nil, err
	}
	asked := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !packageName.MatchString(name) })
	slices.Sort(asked)
	origins := map[string]Origin{}
	for batch := range slices.Chunk(slices.Compact(asked), originBatch) {
		output, err := m.run(ctx, "/usr/bin/apt-cache", append([]string{"policy", "--"}, batch...)...)
		if err != nil {
			return nil, err
		}
		addOrigins(origins, string(output), labels)
	}
	return origins, nil
}

// parseRepositories maps the line that names a repository to its "o=" label.
func parseRepositories(output string) (map[string]string, error) {
	// The last section: without it the output was cut.
	if !strings.Contains(output, "\nPinned packages:") {
		return nil, errors.New("unexpected output of apt-cache")
	}
	labels, repo := map[string]string{}, ""
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\n")
		if release, found := strings.CutPrefix(line, "     release "); found {
			for _, field := range strings.Split(release, ",") {
				if label, found := strings.CutPrefix(field, "o="); found {
					labels[repo] = label
				}
			}
		} else if !strings.HasPrefix(line, "     ") {
			_, repo, _ = strings.Cut(strings.TrimSpace(line), " ") // without the priority
		}
	}
	return labels, nil
}

// addOrigins reads "apt-cache policy NAME...". Only the repositories of the
// installed version, marked "***", count.
func addOrigins(origins map[string]Origin, output string, labels map[string]string) {
	name, installed := "", false
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\n")
		switch {
		case strings.HasPrefix(line, "        "): // a repository of a version
			_, repo, _ := strings.Cut(strings.TrimSpace(line), " ")
			if !installed || repo == "/var/lib/dpkg/status" {
				continue
			}
			if distroLabel(labels[repo]) {
				origins[name] = OriginDistro
			} else if origins[name] == OriginUnknown {
				origins[name] = OriginOther
			}
		case strings.HasPrefix(line, " "):
			installed = strings.HasPrefix(line, " *** ")
		default:
			name, installed = strings.TrimSuffix(line, ":"), false
		}
	}
}
