package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

var day0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func finding(fp string, severity model.Severity, reasons ...string) model.Finding {
	return model.Finding{Fingerprint: fp, Kind: model.KindPackage, Severity: severity,
		ProjectID: "p1", Subject: fp, Reasons: reasons}
}

func always(model.Finding) bool { return true }
func never(model.Finding) bool  { return false }

func findingStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// scan runs a sync on the given day, with every place checked.
func scan(t *testing.T, s *Store, day int, found ...model.Finding) {
	t.Helper()
	must(t, s.SyncFindings(context.Background(), day0.AddDate(0, 0, day), found, always))
}

func list(t *testing.T, s *Store) []StoredFinding {
	t.Helper()
	all, err := s.Findings(context.Background())
	must(t, err)
	return all
}

func one(t *testing.T, s *Store) StoredFinding {
	t.Helper()
	all := list(t, s)
	if len(all) != 1 {
		t.Fatalf("want one finding, got %+v", all)
	}
	return all[0]
}

func pending(t *testing.T, s *Store) int {
	t.Helper()
	all, err := s.PendingFindings(context.Background())
	must(t, err)
	return len(all)
}

func told(t *testing.T, s *Store, severity model.Severity) {
	t.Helper()
	must(t, s.MarkNotified(context.Background(), "a", severity))
}

func expect(t *testing.T, s *Store, status string, notified model.Severity) {
	t.Helper()
	f := one(t, s)
	if f.Status != status || f.NotifiedSeverity != notified {
		t.Fatalf("got status %q notified %q, want %q %q", f.Status, f.NotifiedSeverity, status, notified)
	}
}

func TestSyncNewThenSame(t *testing.T) {
	s := findingStore(t)
	scan(t, s, 0, finding("a", model.Red, "kev"))
	expect(t, s, "open", "")
	first := one(t, s)
	if pending(t, s) != 1 || !first.SnoozedUntil.IsZero() || !first.FirstSeen.Equal(day0) {
		t.Fatalf("new finding: %+v", first)
	}
	scan(t, s, 1, finding("a", model.Red, "kev"))
	second := one(t, s)
	first.LastSeen = day0.AddDate(0, 0, 1)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("only last_seen may change:\n%+v\n%+v", first, second)
	}
}

func TestSyncSeverityFallAndRise(t *testing.T) {
	s := findingStore(t)
	scan(t, s, 0, finding("a", model.Yellow))
	told(t, s, model.Yellow)
	scan(t, s, 1, finding("a", model.Red))
	if pending(t, s) != 1 {
		t.Fatal("yellow to red must be pending again")
	}
	told(t, s, model.Red)
	told(t, s, model.Grey) // never lowers
	expect(t, s, "open", model.Red)
	scan(t, s, 2, finding("a", model.Yellow))
	expect(t, s, "open", model.Yellow)
	told(t, s, model.Red) // a late message about the old severity
	expect(t, s, "open", model.Yellow)
	scan(t, s, 3, finding("a", model.Red))
	if pending(t, s) != 1 {
		t.Fatal("a later rise must be told again")
	}
}

func TestSyncResolve(t *testing.T) {
	s := findingStore(t)
	ctx := context.Background()
	scan(t, s, 0, finding("a", model.Red))
	told(t, s, model.Red)
	before := one(t, s)

	must(t, s.SyncFindings(ctx, day0.AddDate(0, 0, 1), nil, never))
	if after := one(t, s); !reflect.DeepEqual(before, after) {
		t.Fatalf("an unchecked place changed: %+v", after)
	}

	var asked []string
	must(t, s.SyncFindings(ctx, day0.AddDate(0, 0, 2), nil, func(f model.Finding) bool {
		asked = append(asked, f.Subject)
		return true
	}))
	if len(list(t, s)) != 0 || !slices.Equal(asked, []string{"a"}) {
		t.Fatalf("not resolved, asked %v", asked)
	}
	for _, err := range []error{
		s.MarkNotified(ctx, "a", model.Red),
		s.SnoozeFinding(ctx, "a", day0.AddDate(1, 0, 0)),
		s.IgnoreFinding(ctx, "a"),
		s.IgnoreFinding(ctx, "unknown"),
	} {
		if !errors.Is(err, ErrNoFinding) {
			t.Fatalf("want ErrNoFinding, got %v", err)
		}
	}

	scan(t, s, 3, finding("a", model.Red))
	expect(t, s, "open", "")
	if !one(t, s).FirstSeen.Equal(day0.AddDate(0, 0, 3)) {
		t.Fatal("a returned finding is new")
	}
}

func TestSyncSnoozed(t *testing.T) {
	tests := []struct {
		name     string
		day      int
		severity model.Severity
		status   string
		notified model.Severity
	}{
		{"still asleep", 1, model.Yellow, "snoozed", model.Yellow},
		{"severity fell", 1, model.Grey, "snoozed", model.Grey},
		{"time passed", 5, model.Yellow, "open", ""},
		{"severity rose", 1, model.Red, "open", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := findingStore(t)
			scan(t, s, 0, finding("a", model.Yellow))
			told(t, s, model.Yellow)
			must(t, s.SnoozeFinding(context.Background(), "a", day0.AddDate(0, 0, 5)))
			if pending(t, s) != 0 || !one(t, s).SnoozedUntil.Equal(day0.AddDate(0, 0, 5)) {
				t.Fatal("not snoozed")
			}
			scan(t, s, test.day, finding("a", test.severity))
			woken, err := s.WakeSnoozed(context.Background(), day0.AddDate(0, 0, test.day)) // as the bot does after every scan
			if must(t, err); (len(woken) == 1) != (test.name == "time passed") {
				t.Errorf("woken: %v", woken)
			}
			expect(t, s, test.status, test.notified)
			if one(t, s).SnoozedUntil.IsZero() != (test.status == "open") {
				t.Fatalf("snoozed_until: %v", one(t, s).SnoozedUntil)
			}
		})
	}
}

func TestSnoozeZeroTime(t *testing.T) {
	s := findingStore(t)
	scan(t, s, 0, finding("a", model.Yellow))
	if s.SnoozeFinding(context.Background(), "a", time.Time{}) == nil {
		t.Fatal("zero time accepted")
	}
	expect(t, s, "open", "")
}

func TestSyncIgnoredReopensOnce(t *testing.T) {
	for _, reason := range []string{"kev", "malicious"} {
		t.Run(reason, func(t *testing.T) {
			s := findingStore(t)
			ctx := context.Background()
			scan(t, s, 0, finding("a", model.Yellow))
			told(t, s, model.Yellow)
			must(t, s.IgnoreFinding(ctx, "a"))
			scan(t, s, 1, finding("a", model.Red))
			expect(t, s, "ignored", model.Yellow)
			scan(t, s, 2, finding("a", model.Red, reason))
			expect(t, s, "open", "")
			must(t, s.IgnoreFinding(ctx, "a"))
			scan(t, s, 3, finding("a", model.Red))
			scan(t, s, 4, finding("a", model.Red, reason))
			expect(t, s, "ignored", "")
		})
	}
}

func TestSyncUrgentMarker(t *testing.T) {
	s := findingStore(t)
	ctx := context.Background()
	// Seen while open: ignoring it later is final.
	scan(t, s, 0, finding("a", model.Red, "kev"))
	must(t, s.IgnoreFinding(ctx, "a"))
	scan(t, s, 1, finding("a", model.Red, "kev"))
	expect(t, s, "ignored", "")
	// Resolved and back: the marker starts again.
	scan(t, s, 2)
	scan(t, s, 3, finding("a", model.Red))
	must(t, s.IgnoreFinding(ctx, "a"))
	scan(t, s, 4, finding("a", model.Red, "kev"))
	expect(t, s, "open", "")
}

func TestSyncUnreadableRow(t *testing.T) {
	s := findingStore(t)
	scan(t, s, 0, finding("a", model.Red))
	_, err := s.db.Exec("UPDATE findings SET data_json = 'broken'")
	must(t, err)
	scan(t, s, 1) // left as it is, although everything was checked
	if len(list(t, s)) != 0 {
		t.Fatal("an unreadable row must be skipped")
	}
	var status string
	must(t, s.db.QueryRow("SELECT status FROM findings").Scan(&status))
	if status != "open" {
		t.Fatalf("status %q", status)
	}
	scan(t, s, 2, finding("a", model.Red))
	if f := one(t, s); f.Subject != "a" {
		t.Fatalf("not replaced: %+v", f)
	}
}

func TestSyncDuplicateAndCancel(t *testing.T) {
	s := findingStore(t)
	ctx := context.Background()
	twice := []model.Finding{finding("a", model.Red), finding("a", model.Red)}
	if s.SyncFindings(ctx, day0, twice, always) == nil || len(list(t, s)) != 0 {
		t.Fatal("duplicate fingerprint accepted")
	}

	scan(t, s, 0, finding("a", model.Red))
	before := one(t, s)
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	// Cancel in the middle: the new finding is already written by then.
	err := s.SyncFindings(cancelled, day0.AddDate(0, 0, 1), []model.Finding{finding("b", model.Red)},
		func(model.Finding) bool { cancel(); return true })
	if err == nil {
		t.Fatal("want an error")
	}
	if after := one(t, s); !reflect.DeepEqual(before, after) {
		t.Fatalf("not rolled back: %+v", after)
	}
}

func TestFindingsOrder(t *testing.T) {
	s := findingStore(t)
	scan(t, s, 0, finding("y", model.Yellow), finding("g", model.Grey))
	scan(t, s, 1, finding("y", model.Yellow), finding("g", model.Grey),
		finding("r2", model.Red), finding("r1", model.Red), finding("a", model.Yellow))
	var got []string
	for _, f := range list(t, s) {
		got = append(got, f.Fingerprint)
	}
	if want := []string{"r1", "r2", "y", "a", "g"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	must(t, err)
	return body
}

func openCopy(t *testing.T, path string) *Store {
	t.Helper()
	s, err := OpenCopy(context.Background(), path, t.TempDir())
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenCopyWithWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	original, err := Open(context.Background(), path)
	must(t, err)
	defer original.Close()
	scan(t, original, 0, finding("a", model.Red))
	main, wal := readFile(t, path), readFile(t, path+"-wal")
	if len(wal) == 0 {
		t.Fatal("test needs uncheckpointed content")
	}

	s := openCopy(t, path)
	one(t, s)
	scan(t, s, 1) // writing to the copy
	if !slices.Equal(main, readFile(t, path)) || !slices.Equal(wal, readFile(t, path+"-wal")) {
		t.Fatal("the original changed")
	}
	one(t, original)
}

func TestOpenCopyClosedOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a?b#c")
	original, err := Open(context.Background(), path)
	must(t, err)
	scan(t, original, 0, finding("a", model.Red))
	must(t, original.Close())
	before := readFile(t, path)

	one(t, openCopy(t, path))
	if !slices.Equal(before, readFile(t, path)) {
		t.Fatal("the original changed")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			t.Fatalf("%s was created next to the original", suffix)
		}
	}
}

func TestOpenCopyUnusable(t *testing.T) {
	dir := t.TempDir()
	damaged := filepath.Join(dir, "damaged")
	must(t, os.WriteFile(damaged, []byte("this is not a database, not at all"), 0o600))
	newer := filepath.Join(dir, "newer")
	s, err := Open(context.Background(), newer)
	must(t, err)
	_, err = s.db.Exec("PRAGMA user_version = 999")
	must(t, err)
	must(t, s.Close())

	for _, path := range []string{filepath.Join(dir, "missing"), damaged, newer, dir} {
		copied := openCopy(t, path)
		if len(list(t, copied)) != 0 || copied.CorruptCopy != "" {
			t.Fatalf("%s: want an empty database", path)
		}
	}
	if string(readFile(t, damaged)) != "this is not a database, not at all" {
		t.Fatal("the original changed")
	}
}

// A broken collector must not keep a finding quiet after its time.
func TestSnoozeEndsWithoutBeingFound(t *testing.T) {
	ctx, now := t.Context(), time.Unix(1_000_000, 0)
	s := mustOpen(t, filepath.Join(t.TempDir(), "x.db"))
	f := model.Finding{Fingerprint: "a", Kind: model.KindPackage, Severity: model.Red}
	unchecked := func(model.Finding) bool { return false }
	if err := errors.Join(s.SyncFindings(ctx, now, []model.Finding{f}, unchecked), s.MarkNotified(ctx, "a", model.Red),
		s.SnoozeFinding(ctx, "a", now.Add(time.Hour)), s.SyncFindings(ctx, now.Add(30*time.Minute), nil, unchecked)); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.PendingFindings(ctx); err != nil || len(pending) != 0 {
		t.Fatalf("too early: %v %v", pending, err)
	}
	// A scan that ends just then must not swallow the reminder.
	if err := s.SyncFindings(ctx, now.Add(time.Hour), nil, unchecked); err != nil {
		t.Fatal(err)
	}
	if woken, err := s.WakeSnoozed(ctx, now.Add(time.Hour)); err != nil || len(woken) != 1 {
		t.Fatalf("no reminder: %v %v", woken, err)
	}
	if pending, err := s.PendingFindings(ctx); err != nil || len(pending) != 1 {
		t.Errorf("still quiet: %v %v", pending, err)
	}
}

// The owner ignored it while it was harmless, or for another reason.
func TestIgnoredThenUrgent(t *testing.T) {
	tests := []struct {
		name          string
		before, after model.Finding
		status        string
	}{
		{"starts to run", finding("a", model.Yellow, "kev", "not_running"), finding("a", model.Red, "kev"), "open"},
		{"not only for development", finding("a", model.Grey, "kev", "dev"), finding("a", model.Red, "kev"), "open"},
		{"attacked, then malicious", finding("a", model.Red, "kev"), finding("a", model.Red, "malicious"), "open"},
		{"malicious, then attacked", finding("a", model.Red, "malicious"), finding("a", model.Red, "kev", "malicious"), "open"},
		{"the same", finding("a", model.Red, "kev"), finding("a", model.Red, "kev"), "ignored"},
		{"still does not run", finding("a", model.Yellow, "high"), finding("a", model.Yellow, "kev", "not_running"), "ignored"},
	}
	for _, test := range tests {
		s := findingStore(t)
		scan(t, s, 0, test.before)
		must(t, s.IgnoreFinding(t.Context(), "a"))
		scan(t, s, 1, test.after)
		if got := one(t, s).Status; got != test.status {
			t.Errorf("%s: %s, want %s", test.name, got, test.status)
		}
	}
}

func TestOldFindingsAreForgotten(t *testing.T) {
	s := findingStore(t)
	rows := func() (count int) {
		must(t, s.db.QueryRow("SELECT count(*) FROM findings").Scan(&count))
		return count
	}
	scan(t, s, 0, finding("solved", model.Red))
	scan(t, s, 90)
	if rows() != 1 {
		t.Error("forgotten too early")
	}
	scan(t, s, 91)
	if rows() != 0 {
		t.Error("a solved finding is kept for ever")
	}

	// Invented projects that come and go, after two real findings.
	defer func(old int) { maxUnseen = old }(maxUnseen)
	maxUnseen = 50
	hidden := func(day int, found ...model.Finding) {
		must(t, s.SyncFindings(t.Context(), day0.AddDate(0, 0, day), found, never))
	}
	hidden(100, finding("real", model.Red), finding("grey", model.Grey))
	many := []model.Finding{}
	for i := range maxUnseen {
		many = append(many, finding(fmt.Sprint("x", i), model.Red))
	}
	hidden(101, many...)
	must(t, s.MarkNotified(t.Context(), "x3", model.Red))
	if rows() != maxUnseen+2 {
		t.Errorf("%d rows: what was just found must stay", rows())
	}
	hidden(102, finding("new", model.Grey), finding("new2", model.Grey))
	left := map[string]bool{}
	for _, f := range list(t, s) {
		left[f.Fingerprint] = true
	}
	if len(left) != maxUnseen+2 || left["x3"] || !left["real"] || !left["new"] || left["grey"] {
		t.Errorf("%d left, real %v, new %v, grey %v", len(left), left["real"], left["new"], left["grey"])
	}
}

func TestSolvedFindingsHaveALimit(t *testing.T) {
	defer func(old int) { maxUnseen = old }(maxUnseen)
	maxUnseen = 5
	s := findingStore(t)
	for day := range 9 {
		scan(t, s, day, finding(fmt.Sprint(day), model.Red))
	}
	var count, oldest int
	must(t, s.db.QueryRow("SELECT count(*), min(CAST(fingerprint AS INTEGER)) FROM findings").Scan(&count, &oldest))
	if count != maxUnseen+1 || oldest != 3 {
		t.Errorf("%d rows, the oldest is %d", count, oldest)
	}
}

func TestPruneKeepsKEV(t *testing.T) {
	s := findingStore(t)
	must(t, s.SaveFeeds(t.Context(), FeedEntry{Key: "kev", FetchedAt: day0}, FeedEntry{Key: "x", FetchedAt: day0}))
	must(t, s.PruneFeeds(t.Context(), day0.AddDate(1, 0, 0)))
	found, err := s.Feeds(t.Context(), "kev", "x")
	if must(t, err); len(found) != 1 || found["kev"].Key != "kev" {
		t.Errorf("left: %v", found)
	}
}

// While a source does not answer, an attacked problem must not look harmless.
func TestSyncUnsureKeepsSeverity(t *testing.T) {
	s := findingStore(t)
	red := finding("a", model.Red, "kev")
	red.VulnIDs = []string{"CVE-2024-1"}
	scan(t, s, 1, red)
	unsure := finding("a", model.Yellow, "x")
	unsure.Unsure = true
	scan(t, s, 2, unsure)
	if f := one(t, s); f.Severity != model.Red || f.Reasons[0] != "kev" || len(f.VulnIDs) != 1 {
		t.Errorf("%+v", f)
	}
	scan(t, s, 3, finding("a", model.Yellow, "x"))
	if f := one(t, s); f.Severity != model.Yellow || f.Reasons[0] != "x" {
		t.Errorf("%+v", f)
	}
}

// Every user can invent projects, so the server itself comes first.
func TestOwnFindingsFirst(t *testing.T) {
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Unix(1_800_000_000, 0)
	all := []model.Finding{
		{Fingerprint: "invented", Severity: model.Red, ProjectID: "p", Reasons: []string{"malicious"}},
		{Fingerprint: "database", Severity: model.Red},
		{Fingerprint: "yellow", Severity: model.Yellow},
	}
	if err := s.SyncFindings(t.Context(), now, all, nil); err != nil {
		t.Fatal(err)
	}
	list, err := s.Findings(t.Context())
	if err != nil || list[0].Fingerprint != "database" || list[1].Fingerprint != "invented" {
		t.Error(list, err)
	}

	// A new owner sees also what the old one has hidden.
	if err := s.IgnoreFinding(t.Context(), "database"); err != nil {
		t.Fatal(err)
	}
	// This was made while the clock was years ahead.
	if err := s.SnoozeFinding(t.Context(), "invented", now.AddDate(5, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if woken, err := s.WakeSnoozed(t.Context(), now); err != nil || len(woken) != 1 {
		t.Error("snoozed for years:", woken, err)
	}
	if err := s.ForgetTold(t.Context()); err != nil {
		t.Fatal(err)
	}
	if list, err := s.PendingFindings(t.Context()); err != nil || len(list) != 3 {
		t.Error(list, err)
	}
}

// A user with any number of invented projects, which look worse than every real
// one, must not keep the findings of another user from being told.
func TestUsersTakeTurns(t *testing.T) {
	s := findingStore(t)
	real := finding("real", model.Red, "critical_remote")
	real.Owner = "1001"
	port := model.Finding{Fingerprint: "port", Kind: "port", Severity: model.Red, Subject: "redis", Owner: "1000"}
	found := []model.Finding{real, port, {Fingerprint: "own", Kind: "port", Severity: model.Red, Subject: "mysql"}}
	for i := range 200 {
		f := finding(fmt.Sprintf("fake%03d", i), model.Red, "malicious")
		f.Owner, f.ProjectID = "1000", fmt.Sprint(i)
		found = append(found, f)
	}
	scan(t, s, 0, found...)
	all := list(t, s)
	if all[0].Fingerprint != "own" {
		t.Errorf("the server's own finding is not first: %s", all[0].Fingerprint)
	}
	if at := slices.IndexFunc(all, func(f StoredFinding) bool { return f.Fingerprint == "real" }); at > 2 {
		t.Errorf("the real finding is number %d", at+1)
	}
}
