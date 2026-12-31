// Asking OSV which vulnerabilities the installed packages have. First the IDs
// of all packages in batches, then the details of every new or changed ID, and
// at last the records of several databases about one problem are joined.
package feeds

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Yescrypt/servradar/internal/model"
	"github.com/Yescrypt/servradar/internal/store"
)

// Vulnerability is one problem. Records of several databases about it are joined.
type Vulnerability struct {
	ID      string   // the main ID
	Aliases []string // all other IDs, sorted
	CVEs    []string // sorted
	// Mentioned: CVEs only named in the text, links or "related"; set only when CVEs is empty.
	Mentioned []string
	Summary   string
	Severity  string   // as the source words it, lower case: "critical", "high", "moderate", "low"..., "" unknown
	CVSS      []string // vectors
	CWEs      []string
	Malicious bool // ID or alias starts with MAL-
	Affected  []Affected
	Complete  bool // false: only the ID is known, details could not be fetched
}

// Affected is a package with the versions that have the problem.
type Affected struct {
	Ecosystem string
	Name      string
	Ranges    []Range
}

// Range is one stretch of bad versions.
type Range struct {
	Introduced   string
	Fixed        string
	LastAffected string
}

// PackageResult is what is known about one package.
type PackageResult struct {
	Package   model.Package
	Vulns     []Vulnerability
	CheckedAt time.Time // zero: nothing is known about this package
	Reason    string    // why it was not checked, "" when checked
}

// Why a package was not checked.
const (
	ReasonPrivate      = "private"
	ReasonUncomparable = "uncomparable"
	ReasonUnavailable  = "unavailable"
	ReasonInvalid      = "invalid"
)

const (
	osvBatchURL    = "https://api.osv.dev/v1/querybatch"
	osvVulnURL     = "https://api.osv.dev/v1/vulns/"
	osvBatchSize   = 500
	osvMaxPages    = 50
	osvParallel    = 8
	osvMaxName     = 214 // the limit of npm
	osvMaxVersion  = 100
	osvMaxSummary  = 300
	osvMaxMentions = 20
	osvMaxRefused  = 20  // packages in one run
	osvSaveEvery   = 200 // details
)

var (
	// An ID goes into an address and to the user, so only plain ones pass.
	osvIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)
	osvCVEID     = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	osvCVEInText = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// osvListed is one line of the answer to a batch.
type osvListed struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// osvQuery is one package version that is asked about.
type osvQuery struct {
	ecosystem, name, version string

	found   []osvListed
	online  bool // found is the complete answer of this run
	checked time.Time
	reason  string
}

func (q *osvQuery) key() string {
	return "osv:package:" + q.ecosystem + "/" + q.name + "@" + q.version
}

// Packages returns one result for every package, in the same order. The error
// is only for a broken database or a cancelled ctx.
func (f *Feeds) Packages(ctx context.Context, packages []model.Package) ([]PackageResult, error) {
	results := make([]PackageResult, len(packages))
	asked := make([]*osvQuery, len(packages)) // nil when the package is not asked
	unique := map[string]*osvQuery{}
	queries := []*osvQuery{}
	for i, p := range packages {
		results[i] = PackageResult{Package: p, Reason: f.osvSkip(p)}
		if results[i].Reason != "" {
			continue
		}
		q := &osvQuery{ecosystem: p.Ecosystem, name: p.Name, version: p.Version}
		if known := unique[q.key()]; known != nil {
			q = known
		} else {
			unique[q.key()] = q
			queries = append(queries, q)
		}
		asked[i] = q
	}
	refused := 0
	for batch := range slices.Chunk(queries, osvBatchSize) {
		f.osvAsk(ctx, batch, &refused)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	save, allListed, err := f.osvLists(ctx, queries)
	if err != nil {
		return nil, err
	}
	details, more, allDetails, err := f.osvDetails(ctx, queries)
	if err != nil {
		return nil, err
	}
	save = append(save, more...)
	if allListed && allDetails {
		save = append(save, f.updated(SourceOSV))
	}
	if err := f.store.SaveFeeds(ctx, save...); err != nil {
		return nil, err
	}
	joined := map[*osvQuery][]Vulnerability{}
	for _, q := range queries {
		joined[q] = osvJoin(q.found, details)
	}
	for i, q := range asked {
		if q != nil {
			results[i].Vulns, results[i].CheckedAt, results[i].Reason = joined[q], q.checked, q.reason
		}
	}
	return results, nil
}

// osvSkip tells why a package must not go into a request. One bad ecosystem or
// empty name makes OSV refuse the whole batch, and for versions that cannot be
// compared it answers with a wrong list.
func (f *Feeds) osvSkip(p model.Package) string {
	known := p.Ecosystem == ecosystemNPM || p.Ecosystem == ecosystemPackagist || p.Ecosystem == ecosystemPyPI ||
		strings.HasPrefix(p.Ecosystem, "Ubuntu:") || strings.HasPrefix(p.Ecosystem, "Debian:")
	switch {
	case f.isPrivate(p):
		return ReasonPrivate
	case p.Uncomparable:
		return ReasonUncomparable
	case !known || p.Name == "" || len(p.Name) > osvMaxName || p.Version == "" || len(p.Version) > osvMaxVersion:
		return ReasonInvalid
	}
	return ""
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQuestion struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPage struct {
	Vulns         []osvListed `json:"vulns"`
	NextPageToken string      `json:"next_page_token"`
}

// osvAsk asks one batch. A refused batch is halved until the bad query is
// alone, so that all others still get their answer. When too many are refused,
// OSV has a problem and not the packages: the rest counts as not answered.
func (f *Feeds) osvAsk(ctx context.Context, batch []*osvQuery, refused *int) {
	if *refused >= osvMaxRefused {
		return
	}
	questions := make([]osvQuestion, len(batch))
	for i, q := range batch {
		questions[i] = q.question("")
	}
	pages, err := f.osvPost(ctx, questions)
	switch {
	case hasStatus(err, http.StatusBadRequest) && len(batch) > 1:
		f.osvAsk(ctx, batch[:len(batch)/2], refused)
		f.osvAsk(ctx, batch[len(batch)/2:], refused)
	case hasStatus(err, http.StatusBadRequest):
		batch[0].reason = ReasonInvalid
		*refused++
	case err == nil:
		for i, q := range batch {
			f.osvCollect(ctx, q, pages[i])
		}
	}
}

func (q *osvQuery) question(pageToken string) osvQuestion {
	return osvQuestion{osvPackage{q.ecosystem, q.name}, q.version, pageToken}
}

func (f *Feeds) osvPost(ctx context.Context, questions []osvQuestion) ([]osvPage, error) {
	body, err := json.Marshal(map[string][]osvQuestion{"queries": questions})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Results []osvPage `json:"results"`
	}
	if _, err := f.client.do(ctx, request{address: osvBatchURL, body: body, read: jsonInto(&reply)}); err != nil {
		return nil, err
	}
	// The order is the only thing that says which answer is for which package.
	if len(reply.Results) != len(questions) {
		return nil, errContent
	}
	return reply.Results, nil
}

// osvCollect follows the pages of one package. Only a complete list counts: a
// part of it would look like the other problems are solved.
func (f *Feeds) osvCollect(ctx context.Context, q *osvQuery, page osvPage) {
	found := page.Vulns
	for count := 1; page.NextPageToken != ""; count++ {
		if count == osvMaxPages {
			return
		}
		pages, err := f.osvPost(ctx, []osvQuestion{q.question(page.NextPageToken)})
		if err != nil {
			return
		}
		page = pages[0]
		found = append(found, page.Vulns...)
	}
	// Skipping only the odd ID could make the package look clean.
	for _, v := range found {
		if !osvIDPattern.MatchString(v.ID) {
			return
		}
	}
	q.found, q.online, q.checked = found, true, f.client.now()
}

// osvLists saves the new lists and takes the saved ones for packages without an
// answer. all is true when something was asked and everything was answered.
func (f *Feeds) osvLists(ctx context.Context, queries []*osvQuery) (save []store.FeedEntry, all bool, err error) {
	keys := []string{}
	for _, q := range queries {
		if !q.online {
			keys = append(keys, q.key())
		}
	}
	saved, err := f.store.Feeds(ctx, keys...)
	if err != nil {
		return nil, false, err
	}
	answered, failed := false, false
	for _, q := range queries {
		if q.online {
			body, err := json.Marshal(q.found)
			if err != nil {
				return nil, false, err
			}
			save = append(save, store.FeedEntry{Key: q.key(), Body: body, FetchedAt: q.checked})
			answered = true
			continue
		}
		failed = failed || q.reason != ReasonInvalid
		entry, ok := saved[q.key()]
		if ok && json.Unmarshal(entry.Body, &q.found) == nil {
			q.checked, q.reason = entry.FetchedAt, ""
			continue
		}
		q.found = nil
		if q.reason == "" {
			q.reason = ReasonUnavailable
		}
	}
	return save, answered && !failed, nil
}

// osvDetail is what is saved of one record.
type osvDetail struct {
	Modified  string
	Withdrawn bool
	Vuln      Vulnerability
}

// osvWanted is one ID that some package has.
type osvWanted struct {
	id       string
	modified time.Time    // the newest that a list names
	listed   bool         // named by an answer of this run
	packages []osvPackage // that have it

	detail  *osvDetail // nil when nothing is known
	fetched bool
	failed  bool
}

// osvTime reads a time of OSV. The lists have microseconds, the records
// nanoseconds, so both are cut to compare them.
func osvTime(text string) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, text) // zero when unreadable
	return at.Truncate(time.Microsecond)
}

// osvDetails returns the details of every listed ID. all is false when one of
// them could not be fetched.
func (f *Feeds) osvDetails(ctx context.Context, queries []*osvQuery) (map[string]*osvDetail, []store.FeedEntry, bool, error) {
	wanted := map[string]*osvWanted{}
	for _, q := range queries {
		for _, v := range q.found {
			w := wanted[v.ID]
			if w == nil {
				w = &osvWanted{id: v.ID}
				wanted[v.ID] = w
			}
			if at := osvTime(v.Modified); at.After(w.modified) {
				w.modified = at
			}
			w.listed = w.listed || q.online
			w.packages = append(w.packages, osvPackage{q.ecosystem, q.name})
		}
	}
	if err := f.osvLoad(ctx, wanted); err != nil {
		return nil, nil, false, err
	}
	if err := f.osvFetchAll(ctx, wanted); err != nil {
		return nil, nil, false, err
	}
	details := map[string]*osvDetail{}
	save := []store.FeedEntry{}
	all := true
	for id, w := range wanted {
		details[id] = w.detail
		all = all && !w.failed
		// Saving again what is still listed keeps it from being pruned.
		if w.detail != nil && w.listed && !w.fetched {
			entry, err := f.osvEntry(w)
			if err != nil {
				return nil, nil, false, err
			}
			save = append(save, entry)
		}
	}
	return details, save, all, nil
}

func (f *Feeds) osvEntry(w *osvWanted) (store.FeedEntry, error) {
	body, err := json.Marshal(w.detail)
	return store.FeedEntry{Key: "osv:vuln:" + w.id, Body: body, FetchedAt: f.client.now()}, err
}

func (f *Feeds) osvLoad(ctx context.Context, wanted map[string]*osvWanted) error {
	keys := []string{}
	for id := range wanted {
		keys = append(keys, "osv:vuln:"+id)
	}
	saved, err := f.store.Feeds(ctx, keys...)
	if err != nil {
		return err
	}
	for id, w := range wanted {
		var detail osvDetail
		if json.Unmarshal(saved["osv:vuln:"+id].Body, &detail) == nil {
			w.detail = &detail
		}
	}
	return nil
}

// osvFetchAll gets what is missing or changed. It saves from time to time: the
// first run can need thousands of records, and must not start again from
// nothing when it is interrupted.
func (f *Feeds) osvFetchAll(ctx context.Context, wanted map[string]*osvWanted) error {
	missing := []*osvWanted{}
	for _, id := range slices.Sorted(maps.Keys(wanted)) {
		if !wanted[id].isKnown() {
			missing = append(missing, wanted[id])
		}
	}
	for part := range slices.Chunk(missing, osvSaveEvery) {
		f.osvFetchPart(ctx, part)
		save := []store.FeedEntry{}
		for _, w := range part {
			if w.fetched {
				entry, err := f.osvEntry(w)
				if err != nil {
					return err
				}
				save = append(save, entry)
			}
		}
		// What has arrived is saved even when ctx was cancelled meanwhile.
		if err := f.store.SaveFeeds(context.WithoutCancel(ctx), save...); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// isKnown tells whether the saved detail is new enough and was reduced with
// all packages in mind that have the problem now.
func (w *osvWanted) isKnown() bool {
	if w.detail == nil || w.modified.After(osvTime(w.detail.Modified)) {
		return false
	}
	for _, p := range w.packages {
		if !slices.ContainsFunc(w.detail.Vuln.Affected, p.isOf) {
			return false
		}
	}
	return true
}

func (p osvPackage) isOf(a Affected) bool { return a.Ecosystem == p.Ecosystem && a.Name == p.Name }

// osvFetchPart asks for a few records at the same time.
func (f *Feeds) osvFetchPart(ctx context.Context, part []*osvWanted) {
	var group sync.WaitGroup
	free := make(chan struct{}, osvParallel)
	for _, w := range part {
		free <- struct{}{}
		group.Go(func() {
			defer func() { <-free }()
			f.osvFetch(ctx, w)
		})
	}
	group.Wait()
}

// osvFetch keeps the saved older detail when the new one cannot be fetched.
func (f *Feeds) osvFetch(ctx context.Context, w *osvWanted) {
	var record osvRecord
	_, err := f.client.do(ctx, request{address: osvVulnURL + url.PathEscape(w.id), read: jsonInto(&record)})
	if err != nil || record.ID != w.id {
		// A deleted record never comes back. The problem is still reported by its ID.
		w.failed = !hasStatus(err, http.StatusNotFound)
		return
	}
	packages := w.packages
	if w.detail != nil { // packages of other runs, which would fetch it again
		for _, a := range w.detail.Vuln.Affected {
			packages = append(packages, osvPackage{a.Ecosystem, a.Name})
		}
	}
	detail := record.extract(packages)
	w.detail, w.fetched = &detail, true
}

// osvRecord is the part of an OSV record that we use.
type osvRecord struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Related   []string `json:"related"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	// Every database writes here what it likes, so it is read separately.
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	AffectedPackages []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// osvText makes a text of others safe to show and limits its length.
// model.CleanName is not used, as it cuts at 80.
func osvText(text string, limit int) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	if runes := []rune(clean); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return clean
}

// osvCVE returns the CVE that an ID stands for, or "". Ubuntu and Debian put
// their name in front of it.
func osvCVE(id string) string {
	id = strings.TrimPrefix(strings.TrimPrefix(id, "UBUNTU-"), "DEBIAN-")
	if osvCVEID.MatchString(id) {
		return id
	}
	return ""
}

// extract keeps what we need. A record about the Linux kernel names hundreds of
// packages, so only the ranges of the given packages are kept.
func (r *osvRecord) extract(packages []osvPackage) osvDetail {
	v := Vulnerability{ID: r.ID, Summary: osvText(r.Summary, osvMaxSummary), Complete: true}
	for _, alias := range r.Aliases {
		if osvIDPattern.MatchString(alias) && alias != r.ID {
			v.Aliases = append(v.Aliases, alias)
		}
	}
	for _, id := range slices.Concat([]string{r.ID}, v.Aliases, r.Upstream) {
		if cve := osvCVE(id); cve != "" {
			v.CVEs = append(v.CVEs, cve)
		}
	}
	r.extractSeverity(&v)
	v.Affected = r.affected(packages)
	if len(v.CVEs) == 0 {
		v.Mentioned = r.mentioned()
	}
	return osvDetail{Modified: osvText(r.Modified, 40), Withdrawn: r.Withdrawn != "", Vuln: v}
}

func (r *osvRecord) extractSeverity(v *Vulnerability) {
	var specific struct {
		Severity string   `json:"severity"`
		CWEs     []string `json:"cwe_ids"`
	}
	// A field of another type is left empty, the others are still read.
	_ = json.Unmarshal(r.DatabaseSpecific, &specific)
	v.Severity = specific.Severity
	for _, s := range r.Severity {
		if strings.HasPrefix(s.Type, "CVSS_") {
			v.CVSS = append(v.CVSS, osvText(s.Score, 200))
		} else if s.Type == "Ubuntu" && v.Severity == "" {
			v.Severity = s.Score
		}
	}
	v.Severity = osvText(strings.ToLower(v.Severity), 20)
	for _, cwe := range specific.CWEs {
		v.CWEs = append(v.CWEs, osvText(cwe, 20))
	}
}

// affected returns an entry for every given package. It has no ranges when the
// record does not tell them.
func (r *osvRecord) affected(packages []osvPackage) []Affected {
	all := []Affected{}
	for _, p := range packages {
		entry := Affected{Ecosystem: p.Ecosystem, Name: p.Name}
		for _, a := range r.AffectedPackages {
			if a.Package.Ecosystem != p.Ecosystem || !strings.EqualFold(a.Package.Name, p.Name) {
				continue
			}
			for _, one := range a.Ranges {
				if one.Type != "GIT" { // commits, not versions
					entry.Ranges = append(entry.Ranges, osvRanges(one.Events)...)
				}
			}
		}
		all = osvAddAffected(all, entry)
	}
	return all
}

// osvRanges cuts a list of events into pairs.
func osvRanges(events []osvEvent) []Range {
	ranges := []Range{}
	open := Range{}
	for _, e := range events {
		if e.Introduced != "" {
			if open.Introduced != "" {
				ranges = append(ranges, open)
			}
			open = Range{Introduced: osvText(e.Introduced, osvMaxVersion)}
		}
		if e.Fixed != "" || e.LastAffected != "" {
			open.Fixed = osvText(e.Fixed, osvMaxVersion)
			open.LastAffected = osvText(e.LastAffected, osvMaxVersion)
			ranges = append(ranges, open)
			open = Range{}
		}
	}
	if open.Introduced != "" {
		ranges = append(ranges, open)
	}
	return ranges
}

// osvAddAffected keeps one entry for every package, without repeated ranges.
func osvAddAffected(all []Affected, more Affected) []Affected {
	i := slices.IndexFunc(all, func(a Affected) bool {
		return a.Ecosystem == more.Ecosystem && a.Name == more.Name
	})
	if i < 0 {
		i = len(all)
		all = append(all, Affected{Ecosystem: more.Ecosystem, Name: more.Name})
	}
	for _, r := range more.Ranges {
		if !slices.Contains(all[i].Ranges, r) {
			all[i].Ranges = append(all[i].Ranges, r)
		}
	}
	return all
}

func (r *osvRecord) mentioned() []string {
	texts := append(slices.Clone(r.Related), r.Details, r.Summary)
	for _, reference := range r.References {
		texts = append(texts, reference.URL)
	}
	found := []string{}
	for _, text := range texts {
		for _, cve := range osvCVEInText.FindAllString(text, -1) {
			if len(found) < osvMaxMentions && len(cve) <= 30 && !slices.Contains(found, cve) {
				found = append(found, cve)
			}
		}
	}
	return found
}

// osvJoin makes one Vulnerability of all records that share an ID or alias.
func osvJoin(found []osvListed, details map[string]*osvDetail) []Vulnerability {
	groupOf := map[string]*[]Vulnerability{} // by every ID of its records
	for _, listed := range found {
		v := Vulnerability{ID: listed.ID}
		if cve := osvCVE(listed.ID); cve != "" {
			v.CVEs = []string{cve}
		}
		if detail := details[listed.ID]; detail != nil {
			if detail.Withdrawn {
				continue
			}
			v = detail.Vuln
		}
		osvGroup(groupOf, v)
	}
	joined := []Vulnerability{}
	done := map[*[]Vulnerability]bool{}
	for _, group := range groupOf {
		if !done[group] {
			done[group] = true
			joined = append(joined, osvMerge(*group))
		}
	}
	slices.SortFunc(joined, func(a, b Vulnerability) int { return strings.Compare(a.ID, b.ID) })
	return joined
}

// osvGroup adds v to the group of its IDs. It can connect groups that had
// nothing in common before.
func osvGroup(groupOf map[string]*[]Vulnerability, v Vulnerability) {
	ids := append([]string{v.ID}, v.Aliases...)
	group := &[]Vulnerability{v}
	for _, id := range ids {
		other := groupOf[id]
		if other == nil || other == group {
			continue
		}
		*group = append(*group, *other...)
		for _, member := range *other {
			for _, known := range append([]string{member.ID}, member.Aliases...) {
				groupOf[known] = group
			}
		}
	}
	for _, id := range ids {
		groupOf[id] = group
	}
}

// osvBefore orders IDs by which one is the best name of a problem.
func osvBefore(a, b string) int {
	rank := func(id string) int {
		for i, prefix := range []string{"MAL-", "GHSA-", "CVE-"} {
			if strings.HasPrefix(id, prefix) {
				return i
			}
		}
		return 3
	}
	if d := rank(a) - rank(b); d != 0 {
		return d
	}
	return strings.Compare(a, b)
}

func osvUnique(list []string) []string {
	slices.Sort(list)
	return slices.Compact(list)
}

func osvMerge(records []Vulnerability) Vulnerability {
	slices.SortFunc(records, func(a, b Vulnerability) int { return osvBefore(a.ID, b.ID) })
	all := Vulnerability{}
	ids := []string{}
	for _, v := range records {
		ids = append(append(ids, v.ID), v.Aliases...)
		all.CVEs = append(all.CVEs, v.CVEs...)
		all.Mentioned = append(all.Mentioned, v.Mentioned...)
		all.CVSS = append(all.CVSS, v.CVSS...)
		all.CWEs = append(all.CWEs, v.CWEs...)
		for _, a := range v.Affected {
			all.Affected = osvAddAffected(all.Affected, a)
		}
		if all.Summary == "" {
			all.Summary = v.Summary
		}
		if all.Severity == "" {
			all.Severity = v.Severity
		}
		all.Complete = all.Complete || v.Complete
	}
	slices.SortFunc(ids, osvBefore)
	ids = slices.Compact(ids)
	all.ID, all.Aliases = ids[0], ids[1:]
	slices.Sort(all.Aliases)
	all.Malicious = strings.HasPrefix(all.ID, "MAL-") // MAL- sorts first
	all.CVEs, all.CVSS, all.CWEs = osvUnique(all.CVEs), osvUnique(all.CVSS), osvUnique(all.CWEs)
	all.Mentioned = osvUnique(all.Mentioned)
	if len(all.CVEs) > 0 {
		all.Mentioned = nil
	}
	return all
}
