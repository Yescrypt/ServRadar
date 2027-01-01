// This file finds versions whose makers give no more security fixes, or will
// stop soon: the system, Django and Laravel in projects, programs in containers,
// in packages of other repositories and in nvm folders.
package checks

import (
	"cmp"
	"context"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	eolSoonDays = 90
	eolOldAfter = 7 * 24 * time.Hour
	eolMost     = 200 // a user can invent projects, they must not fill the report
)

// EOLInput is what the check needs.
type EOLInput struct {
	System     func(ctx context.Context) (*System, error)
	Origins    Origins
	Lifecycles func(ctx context.Context) (map[string]feeds.Lifecycle, error)
	Server     assess.Server                               // projects, containers, what was read
	NVM        func(ctx context.Context) ([]string, error) // Node versions from nvm folders; may be nil
	ESM        func() (enabled, known bool)                // Ubuntu's longer support; nil: unknown
	Now        time.Time
}

// Reason codes of the end of support.
const (
	ReasonEOLEnded       = "eol_ended"
	ReasonEOLSoon        = "eol_soon"
	ReasonEOLPaidSupport = "eol_paid_support" // ESM and LTS may go on longer
	ReasonEOLNVM         = "eol_nvm"
)

// eolPackages are the system packages that tell which release is installed.
var eolPackages = []struct {
	product string
	name    *regexp.Regexp
}{
	{"php", regexp.MustCompile(`^(php|libapache2-mod-php)[0-9]+\.[0-9]+(-cli|-fpm|-cgi)?$`)},
	{"nodejs", regexp.MustCompile(`^nodejs$`)},
	{"python", regexp.MustCompile(`^python3\.[0-9]+$`)},
	{"postgresql", regexp.MustCompile(`^postgresql-[0-9]+(\.[0-9]+)?$`)},
	{"mysql", regexp.MustCompile(`^mysql(-community)?-server(-[0-9]+\.[0-9]+)?$`)},
	{"mariadb", regexp.MustCompile(`^mariadb-server(-[0-9]+\.[0-9]+)?$`)},
	{"redis", regexp.MustCompile(`^redis-server$`)},
}

// eolVariables are the names that the collector keeps, see model.Container.
// The more exact one comes first.
var eolVariables = []struct{ variable, product string }{
	{"NODE_VERSION", "nodejs"}, {"PHP_VERSION", "php"}, {"PYTHON_VERSION", "python"},
	{"PG_VERSION", "postgresql"}, {"PG_MAJOR", "postgresql"},
	{"MYSQL_VERSION", "mysql"}, {"MARIADB_VERSION", "mariadb"}, {"REDIS_VERSION", "redis"},
}

// eolFrameworks are the products that are packages of a project.
var eolFrameworks = []struct{ ecosystem, name, product string }{
	{"PyPI", "django", "django"},
	{"Packagist", "laravel/framework", "laravel"},
}

// eolRun is the state of one check.
type eolRun struct {
	in         EOLInput
	lifecycles map[string]feeds.Lifecycle
	found      map[string]model.Finding // by fingerprint
	notes      []assess.Note
	noted      map[string]bool
	// blind holds what could not be judged: a product, or "dpkg/" + product.
	// "os", "dpkg" and "nvm" stand for a whole part.
	blind  map[string]bool
	oldest time.Time // of the lifecycles that were used
	cut    bool
}

// EOL returns the check of versions without support.
func EOL(in EOLInput) Check {
	return Check{Name: "eol", Kinds: []string{KindEOL}, Run: func(ctx context.Context) (Result, error) {
		lifecycles, err := in.Lifecycles(ctx)
		if err != nil {
			return Result{}, err
		}
		c := &eolRun{in: in, lifecycles: lifecycles, found: map[string]model.Finding{},
			noted: map[string]bool{}, blind: map[string]bool{}, oldest: in.Now}
		c.system(ctx)
		c.projects()
		c.containers()
		c.nvm(ctx)
		return c.result(), nil
	}}
}

func (c *eolRun) result() Result {
	findings := slices.SortedFunc(maps.Values(c.found), func(a, b model.Finding) int {
		return cmp.Or(b.Severity.Rank()-a.Severity.Rank(), cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	if len(findings) > eolMost {
		c.cut = true
		c.note("eol_cut", "count", strconv.Itoa(len(findings)-eolMost))
		findings = findings[:eolMost]
	}
	if age := c.in.Now.Sub(c.oldest); age > eolOldAfter {
		c.note("eol_old", "days", strconv.Itoa(int(age/(24*time.Hour))))
	}
	return Result{Findings: findings, Notes: c.notes, Covers: c.covers}
}

// note adds a note, the same one only once.
func (c *eolRun) note(code string, params ...string) {
	key := code + "\x00" + strings.Join(params, "\x00")
	if c.noted[key] {
		return
	}
	c.noted[key] = true
	note := assess.Note{Code: code}
	if len(params) > 0 {
		note.Params = map[string]string{}
	}
	for pair := range slices.Chunk(params, 2) {
		note.Params[pair[0]] = pair[1]
	}
	c.notes = append(c.notes, note)
}

// system judges the operating system and the packages of other repositories.
func (c *eolRun) system(ctx context.Context) {
	system, err := c.in.System(ctx)
	if err != nil {
		c.blind["os"], c.blind["dpkg"] = true, true
		c.note("eol_system_unknown")
		return
	}
	c.operatingSystem(system)
	c.packages(ctx, system.Installed)
}

func (c *eolRun) operatingSystem(system *System) {
	id := model.CleanName(system.ID)
	f, _, ok := c.judge(id, system.Version)
	if !ok {
		return
	}
	// Longer support keeps an Ubuntu safe after the date that everybody sees.
	if id == "ubuntu" && c.in.ESM != nil {
		if enabled, known := c.in.ESM(); enabled && known {
			return
		}
	}
	if f.Severity == model.Yellow {
		f.Reasons = append(f.Reasons, ReasonEOLPaidSupport)
	}
	f.Fingerprint = model.Fingerprint(KindEOL, "", id)
	c.add(f)
}

// packages warns only about packages that the distribution does not fix.
func (c *eolRun) packages(ctx context.Context, installed []Installed) {
	products := map[string]string{} // by package name
	for _, p := range installed {
		for _, known := range eolPackages {
			if known.name.MatchString(p.Name) {
				products[p.Name] = mariaOr(known.product, p.Version)
			}
		}
	}
	if len(products) == 0 {
		return
	}
	origins, err := c.in.Origins(ctx, slices.Sorted(maps.Keys(products)))
	if err != nil {
		c.blind["dpkg"] = true
		c.note("eol_origin_unknown")
		return
	}
	for _, p := range installed {
		product, ok := products[p.Name]
		if !ok {
			continue
		}
		switch origins[p.Name] {
		case OriginUnknown:
			c.blind["dpkg/"+product] = true
			c.note("eol_origin_unknown", "package", model.CleanName(p.Name))
		case OriginOther:
			if f, release, ok := c.judge(product, p.Version); ok {
				f.Fingerprint = model.Fingerprint(KindEOL, "", "dpkg/"+product+"/"+release)
				c.add(f)
			}
		}
	}
}

func (c *eolRun) projects() {
	if !c.in.Server.ProjectsRead {
		c.note("projects_unknown")
	}
	if len(c.in.Server.Unchecked) > 0 {
		c.note("projects_incomplete")
	}
	for _, project := range c.in.Server.Projects {
		if project.Source == model.SourceNone {
			c.note("versions_unknown", "project", project.Name, "stack", assess.StackNames[project.Stack])
		}
		for _, p := range project.Packages {
			for _, framework := range eolFrameworks {
				if p.Dev || p.Ecosystem != framework.ecosystem || !strings.EqualFold(p.Name, framework.name) {
					continue
				}
				c.projectVersion(project, framework.product, p.Version)
			}
		}
	}
}

func (c *eolRun) projectVersion(project model.Project, product, version string) {
	f, _, ok := c.judge(product, version)
	if !ok {
		return
	}
	f.Fingerprint = model.Fingerprint(KindEOL, project.ID, product)
	f.ProjectID, f.ProjectName, f.Path, f.OnlyRunning = project.ID, project.Name, project.Path, project.OnlyRunning
	if project.ContainerID != "" {
		f.Container = project.Name
	}
	c.add(f)
}

func (c *eolRun) containers() {
	if !c.in.Server.NetworkRead {
		c.note("network_unknown")
	}
	for _, container := range c.in.Server.Containers {
		if container.State != "running" {
			continue
		}
		done := map[string]bool{}
		for _, known := range eolVariables {
			version := container.Versions[known.variable]
			if version == "" || done[known.product] {
				continue
			}
			done[known.product] = true
			product := mariaOr(known.product, version+" "+container.Image)
			if f, _, ok := c.judge(product, version); ok {
				f.Fingerprint = model.Fingerprint(KindEOL, "docker/"+container.Name, product)
				f.Container = container.Name
				c.add(f)
			}
		}
	}
}

// mariaOr: MariaDB calls itself MySQL in names, but has its own dates.
func mariaOr(product, hint string) string {
	if product == "mysql" && strings.Contains(strings.ToLower(hint), "maria") {
		return "mariadb"
	}
	return product
}

func (c *eolRun) nvm(ctx context.Context) {
	if c.in.NVM == nil {
		c.blind["nvm"] = true
		return
	}
	versions, err := c.in.NVM(ctx)
	if err != nil {
		c.blind["nvm"] = true
		c.note("eol_nvm_unknown")
		return
	}
	for _, version := range versions {
		if f, release, ok := c.judge("nodejs", model.CleanName(version)); ok {
			f.Fingerprint = model.Fingerprint(KindEOL, "", "nvm/nodejs/"+release)
			f.Reasons = append(f.Reasons, ReasonEOLNVM)
			c.add(f)
		}
	}
}

// judge tells whether a version needs a finding, and of which release it is.
// The caller says where it is and sets the fingerprint.
func (c *eolRun) judge(product, version string) (model.Finding, string, bool) {
	lifecycle := c.lifecycles[product]
	release, found := matchRelease(lifecycle.Releases, version)
	if lifecycle.CheckedAt.IsZero() || !found {
		c.blind[product] = true
		c.note("eol_unknown", "product", product)
		return model.Finding{}, "", false
	}
	if lifecycle.CheckedAt.Before(c.oldest) {
		c.oldest = lifecycle.CheckedAt
	}
	// The date is compared with our day, not with the day of the download.
	today := c.in.Now.UTC().Truncate(24 * time.Hour)
	dated := !release.EndsAt.IsZero()
	var f model.Finding
	switch {
	case release.Ended || dated && release.EndsAt.Before(today):
		f = finding(KindEOL, model.Yellow, product, ReasonEOLEnded)
	case dated && release.EndsAt.Sub(today) < eolSoonDays*24*time.Hour:
		f = finding(KindEOL, model.Grey, product, ReasonEOLSoon)
	default:
		return model.Finding{}, "", false
	}
	f.Current, f.EndsAt = version, release.EndsAt
	f.Target = eolTarget(product, lifecycle.Releases, release.Name, today)
	return f, release.Name, true
}

// add joins findings of the same problem: the most urgent one explains it, and
// all versions are listed.
func (c *eolRun) add(f model.Finding) {
	old, ok := c.found[f.Fingerprint]
	if !ok {
		c.found[f.Fingerprint] = f
		return
	}
	current := old.Current
	if !slices.Contains(strings.Split(current, ", "), f.Current) {
		current += ", " + f.Current
	}
	rank := f.Severity.Rank() - old.Severity.Rank()
	if rank > 0 || rank == 0 && f.EndsAt.Before(old.EndsAt) {
		old = f
	}
	old.Current = current
	c.found[f.Fingerprint] = old
}

// versionParts gives the numbers of "v20.11.1" or of a Debian version such as
// "5:7.0.15-1build2", without the epoch and the revision.
func versionParts(version string) []string {
	if _, after, ok := strings.Cut(version, ":"); ok {
		version = after
	}
	version = strings.TrimPrefix(version, "v")
	end := strings.IndexFunc(version, func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
	if end >= 0 {
		version = version[:end]
	}
	return strings.FieldsFunc(version, func(r rune) bool { return r == '.' })
}

// matchRelease finds the longest release name that is a prefix by whole parts,
// so that "20.11" is release "20" and never "2".
func matchRelease(releases []feeds.Release, version string) (best feeds.Release, found bool) {
	parts, longest := versionParts(version), 0
	for _, release := range releases {
		name := versionParts(release.Name)
		if len(name) > longest && len(name) <= len(parts) && slices.Equal(name, parts[:len(name)]) {
			best, longest, found = release, len(name), true
		}
	}
	return best, found
}

// eolTarget is the newest supported release above the installed one, empty when
// there is none: we never advise to go back.
func eolTarget(product string, releases []feeds.Release, installed string, today time.Time) string {
	preferLTS := product == "nodejs" || product == "ubuntu" || product == "django"
	best, bestLTS := installed, ""
	for _, r := range releases {
		if r.Ended || !r.EndsAt.IsZero() && r.EndsAt.Before(today) {
			continue
		}
		if compareRelease(r.Name, best) > 0 {
			best = r.Name
		}
		if preferLTS && r.LTS && compareRelease(r.Name, cmp.Or(bestLTS, installed)) > 0 {
			bestLTS = r.Name
		}
	}
	if best == installed {
		return ""
	}
	return cmp.Or(bestLTS, best)
}

func compareRelease(a, b string) int {
	return slices.CompareFunc(versionParts(a), versionParts(b), func(x, y string) int {
		return cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y))
	})
}

// covers tells whether an older finding would have been found again.
func (c *eolRun) covers(f model.Finding) bool {
	switch {
	case c.cut || c.blind[f.Subject]:
		return false
	case f.ProjectID != "":
		return c.coversProject(f)
	case f.Container != "":
		return c.coversContainer(f.Container)
	case f.Subject == "ubuntu" || f.Subject == "debian":
		return !c.blind["os"]
	case slices.Contains(f.Reasons, ReasonEOLNVM):
		return !c.blind["nvm"]
	}
	return !c.blind["dpkg"] && !c.blind["dpkg/"+f.Subject]
}

func (c *eolRun) coversProject(f model.Finding) bool {
	server := c.in.Server
	for _, p := range server.Projects {
		if p.ID == f.ProjectID {
			return !p.Incomplete && p.Source != model.SourceNone
		}
	}
	// A missing project may be stopped or in a place that was not seen.
	return server.ProjectsRead && len(server.Unchecked) == 0 && !f.OnlyRunning && !(f.Container != "" && server.NoDocker)
}

// coversContainer: a removed container solves its findings, a stopped one not.
func (c *eolRun) coversContainer(name string) bool {
	if !c.in.Server.NetworkRead || c.in.Server.NoDocker {
		return false
	}
	return !slices.ContainsFunc(c.in.Server.Containers, func(container model.Container) bool {
		return container.Name == name && container.State != "running"
	})
}
