package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The values of the status column.
const (
	statusOpen     = "open"
	statusSnoozed  = "snoozed"
	statusIgnored  = "ignored"
	statusResolved = "resolved"
)

// A user of the server can invent projects, so both numbers have a limit.
const keepResolved = 90 * 24 * time.Hour

// longestSnooze: a later end was made while the clock was wrong.
const longestSnooze = 31 * 24 * time.Hour

// maxUnseen is for the solved findings, and for the others that the last scan
// did not see. A variable so that a test can make it small.
var maxUnseen = 10_000

// ErrNoFinding means that there is no unresolved finding with that fingerprint.
var ErrNoFinding = errors.New("no such finding")

// StoredFinding is a finding with what happened to it.
type StoredFinding struct {
	model.Finding
	Status              string // "open", "snoozed", "ignored", "resolved"
	FirstSeen, LastSeen time.Time
	SnoozedUntil        time.Time      // zero when not snoozed
	NotifiedSeverity    model.Severity // "" when the owner was not told
}

// findingData is what data_json holds.
type findingData struct {
	model.Finding
	// The finding was once red because it is attacked or malicious. This keeps
	// an ignored finding from coming back a second time for the same reason.
	AttackedSeen  bool `json:"attacked_seen"`
	MaliciousSeen bool `json:"malicious_seen"`
}

// findingRow is one row of the table.
type findingRow struct {
	fingerprint  string
	severity     model.Severity
	data         findingData
	dataErr      error // data is empty when set
	status       string
	firstSeen    int64
	lastSeen     int64
	snoozedUntil sql.NullInt64
	notified     sql.NullString
}

const selectFindings = `SELECT fingerprint, severity, data_json, status, first_seen, last_seen,
	snoozed_until, notified_severity FROM findings`

// scanRows takes the result of a query directly, so that it works for the
// database and for a transaction.
func scanRows(rows *sql.Rows, err error) (map[string]findingRow, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := map[string]findingRow{}
	for rows.Next() {
		var r findingRow
		var raw string
		err := rows.Scan(&r.fingerprint, &r.severity, &raw, &r.status, &r.firstSeen, &r.lastSeen,
			&r.snoozedUntil, &r.notified)
		if err != nil {
			return nil, err
		}
		if r.dataErr = json.Unmarshal([]byte(raw), &r.data); r.dataErr != nil {
			r.data = findingData{} // a half decoded value must not be trusted
		}
		all[r.fingerprint] = r
	}
	return all, rows.Err()
}

// SyncFindings records the result of one scan. checked tells whether the place
// of a finding was looked at, so that a failed collector resolves nothing. It
// leaves the snoozed ones asleep: WakeSnoozed tells which to remind of.
func (s *Store) SyncFindings(ctx context.Context, now time.Time, found []model.Finding, checked func(model.Finding) bool) error {
	if err := checkUnique(found); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit

	stored, err := scanRows(tx.QueryContext(ctx, selectFindings+" WHERE status <> 'resolved'"))
	if err != nil {
		return err
	}
	for _, f := range found {
		old, known := stored[f.Fingerprint]
		if err := saveFinding(ctx, tx, seen(old, known, f, now)); err != nil {
			return err
		}
		delete(stored, f.Fingerprint)
	}
	// Only the findings that were not found are left.
	if err := resolveMissing(ctx, tx, now, stored, checked); err != nil {
		return err
	}
	if err := forgetOld(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

// forgetOld keeps the urgent ones that the owner was not told about, then the
// oldest: invented projects come later than real ones.
func forgetOld(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE status = 'resolved' AND (last_seen < ? OR fingerprint IN (
		SELECT fingerprint FROM findings WHERE status = 'resolved'
		ORDER BY last_seen DESC, fingerprint LIMIT -1 OFFSET ?))`, now.Add(-keepResolved).Unix(), maxUnseen)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE fingerprint IN (
		SELECT fingerprint FROM findings WHERE status <> 'resolved' AND last_seen < ?
		ORDER BY CASE severity WHEN 'red' THEN 0 WHEN 'yellow' THEN 1 ELSE 2 END,
			notified_severity IS NOT NULL, first_seen, fingerprint
		LIMIT -1 OFFSET ?)`, now.Unix(), maxUnseen)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err == nil && count > 0 {
		slog.Warn("too many findings that were not seen again, the newest are forgotten", "count", count)
	}
	return nil
}

// wakeSnoozed does not ask whether the scan found them: while the collector
// fails, an urgent finding would stay quiet for ever. It returns what it opened.
func wakeSnoozed(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `UPDATE findings SET status = ?, snoozed_until = NULL, notified_severity = NULL
		WHERE status = ? AND (snoozed_until <= ? OR snoozed_until > ?) RETURNING fingerprint`,
		statusOpen, statusSnoozed, now.Unix(), now.Add(longestSnooze).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var woken []string
	for rows.Next() {
		var fingerprint string
		if err := rows.Scan(&fingerprint); err != nil {
			return nil, err
		}
		woken = append(woken, fingerprint)
	}
	slices.Sort(woken) // RETURNING has no order of its own
	return woken, rows.Err()
}

func checkUnique(found []model.Finding) error {
	used := map[string]bool{}
	for _, f := range found {
		if used[f.Fingerprint] {
			return fmt.Errorf("finding %q was given twice", f.Fingerprint)
		}
		used[f.Fingerprint] = true
	}
	return nil
}

// seen returns the new state of the row of a finding that the scan found.
func seen(old findingRow, known bool, f model.Finding, now time.Time) findingRow {
	if known && f.Unsure && old.severity.Rank() > f.Severity.Rank() {
		f.Severity, f.Reasons, f.VulnIDs = old.severity, old.data.Reasons, old.data.VulnIDs
	}
	// Not when it is only yellow or grey, for example because nothing runs.
	attacked := f.Severity == model.Red && slices.Contains(f.Reasons, "kev")
	malicious := f.Severity == model.Red && slices.Contains(f.Reasons, "malicious")
	r := old
	// A resolved problem that returns is not known: it is a new one for the owner.
	if !known {
		r = findingRow{fingerprint: f.Fingerprint, status: statusOpen, firstSeen: now.Unix()}
	} else {
		r.react(f.Severity, attacked && !old.data.AttackedSeen || malicious && !old.data.MaliciousSeen)
	}
	r.severity = f.Severity
	r.lastSeen = now.Unix()
	r.data = findingData{Finding: f, AttackedSeen: r.data.AttackedSeen || attacked, MaliciousSeen: r.data.MaliciousSeen || malicious}
	return r
}

// react changes what the owner decided when the news is bad enough. It must run
// before the row gets the new severity and data.
func (r *findingRow) react(severity model.Severity, newlyUrgent bool) {
	// Without this a fall and a new rise would never be told.
	if model.Severity(r.notified.String).Rank() > severity.Rank() {
		r.notified.String = string(severity)
	}
	switch r.status {
	case statusSnoozed:
		if severity.Rank() > r.severity.Rank() {
			r.reopen()
		}
	case statusIgnored:
		if newlyUrgent {
			r.reopen()
		}
	}
}

func (r *findingRow) reopen() {
	r.status = statusOpen
	r.snoozedUntil = sql.NullInt64{}
	r.notified = sql.NullString{}
}

func saveFinding(ctx context.Context, tx *sql.Tx, r findingRow) error {
	raw, err := json.Marshal(r.data)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO findings (fingerprint, kind, severity, project_id, subject,
			data_json, status, first_seen, last_seen, snoozed_until, notified_severity)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (fingerprint) DO UPDATE SET kind = excluded.kind, severity = excluded.severity,
			project_id = excluded.project_id, subject = excluded.subject, data_json = excluded.data_json,
			status = excluded.status, first_seen = excluded.first_seen, last_seen = excluded.last_seen,
			snoozed_until = excluded.snoozed_until, notified_severity = excluded.notified_severity,
			resolved_at = NULL`,
		r.fingerprint, r.data.Kind, r.severity, r.data.ProjectID, r.data.Subject,
		string(raw), r.status, r.firstSeen, r.lastSeen, r.snoozedUntil, r.notified)
	return err
}

func resolveMissing(ctx context.Context, tx *sql.Tx, now time.Time, missing map[string]findingRow, checked func(model.Finding) bool) error {
	for fingerprint, r := range missing {
		// An unreadable row cannot be shown to checked, so it stays.
		if r.dataErr != nil || !checked(r.data.Finding) {
			continue
		}
		_, err := tx.ExecContext(ctx, "UPDATE findings SET status = ?, snoozed_until = NULL, resolved_at = ? WHERE fingerprint = ?",
			statusResolved, now.Unix(), fingerprint)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r findingRow) stored() StoredFinding {
	f := StoredFinding{
		Finding:          r.data.Finding,
		Status:           r.status,
		FirstSeen:        time.Unix(r.firstSeen, 0).UTC(),
		LastSeen:         time.Unix(r.lastSeen, 0).UTC(),
		NotifiedSeverity: model.Severity(r.notified.String),
	}
	if r.snoozedUntil.Valid {
		f.SnoozedUntil = time.Unix(r.snoozedUntil.Int64, 0).UTC()
	}
	return f
}

// Findings returns all but the resolved ones, the most urgent and oldest first.
// Among the red ones those that are attacked or malicious come before the others.
func (s *Store) Findings(ctx context.Context) ([]StoredFinding, error) {
	rows, err := scanRows(s.db.QueryContext(ctx, selectFindings+" WHERE status <> 'resolved'"))
	if err != nil {
		return nil, err
	}
	var list []StoredFinding
	for fingerprint, r := range rows {
		if r.dataErr != nil {
			slog.Warn("skipping an unreadable finding", "fingerprint", fingerprint)
			continue
		}
		list = append(list, r.stored())
	}
	slices.SortFunc(list, func(a, b StoredFinding) int {
		return cmp.Or(
			cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
			ownRank(a.Finding)-ownRank(b.Finding),
			cmp.Compare(attackRank(b.Finding), attackRank(a.Finding)),
			a.FirstSeen.Compare(b.FirstSeen),
			cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	takeTurns(list)
	return list, nil
}

// takeTurns names one urgent finding of every user, then the second of each,
// and so on. Otherwise a user with thousands of invented ones, which can look
// worse than any real one, would keep those of the others from being told.
func takeTurns(list []StoredFinding) {
	turn, used := map[string]int{}, map[string]int{}
	for _, f := range list {
		if f.Severity == model.Red && f.ByUser() {
			who := "user " + f.Owner
			if f.Container != "" {
				who = "container " + f.Container
			}
			turn[f.Fingerprint] = used[who]
			used[who]++
		}
	}
	slices.SortStableFunc(list, func(a, b StoredFinding) int {
		return cmp.Or(cmp.Compare(b.Severity.Rank(), a.Severity.Rank()), ownRank(a.Finding)-ownRank(b.Finding),
			turn[a.Fingerprint]-turn[b.Fingerprint])
	})
}

// ownRank puts the urgent findings of the server itself first: every user can
// invent projects and open ports, but not those.
func ownRank(f model.Finding) int {
	if f.Severity == model.Red && f.ByUser() {
		return 1
	}
	return 0
}

func attackRank(f model.Finding) int {
	if f.Severity == model.Red && (slices.Contains(f.Reasons, "kev") || slices.Contains(f.Reasons, "malicious")) {
		return 1
	}
	return 0
}

// PendingFindings returns the findings that the owner has to be told about.
func (s *Store) PendingFindings(ctx context.Context) ([]StoredFinding, error) {
	list, err := s.Findings(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(f StoredFinding) bool {
		return f.Status != statusOpen || f.NotifiedSeverity.Rank() >= f.Severity.Rank()
	}), nil
}

// MarkNotified records that the owner was told. It never lowers the value.
func (s *Store) MarkNotified(ctx context.Context, fingerprint string, severity model.Severity) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit

	var current model.Severity
	var notified sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT severity, notified_severity FROM findings
		WHERE fingerprint = ? AND status <> 'resolved'`, fingerprint).Scan(&current, &notified)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoFinding
	}
	if err != nil {
		return err
	}
	// A scan may have lowered the severity while the message was on its way.
	if severity.Rank() > current.Rank() {
		severity = current
	}
	if severity.Rank() <= model.Severity(notified.String).Rank() {
		return nil
	}
	_, err = tx.ExecContext(ctx, "UPDATE findings SET notified_severity = ? WHERE fingerprint = ?", severity, fingerprint)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// SnoozeFinding keeps a finding quiet until the given time.
func (s *Store) SnoozeFinding(ctx context.Context, fingerprint string, until time.Time) error {
	if until.IsZero() {
		return errors.New("snooze needs an end time")
	}
	return s.setStatus(ctx, fingerprint, statusSnoozed, sql.NullInt64{Int64: until.Unix(), Valid: true})
}

// IgnoreFinding keeps a finding quiet for good, unless it becomes urgent.
func (s *Store) IgnoreFinding(ctx context.Context, fingerprint string) error {
	return s.setStatus(ctx, fingerprint, statusIgnored, sql.NullInt64{})
}

func (s *Store) setStatus(ctx context.Context, fingerprint, status string, until sql.NullInt64) error {
	result, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ?, snoozed_until = ?
		WHERE fingerprint = ? AND status <> 'resolved'`, status, until, fingerprint)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return ErrNoFinding
	}
	return err
}

// SolvedSince counts the red and yellow findings that were solved since then.
func (s *Store) SolvedSince(ctx context.Context, since time.Time) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM findings
		WHERE status = ? AND severity IN ('red', 'yellow') AND resolved_at >= ?`, statusResolved, since.Unix()).Scan(&count)
	return count, err
}

// OpenCopy opens a private copy of the database at path, made in dir, so that
// the original is only read. The data is only a cache for the caller: when it
// cannot be copied or used, an empty database is opened instead.
func OpenCopy(ctx context.Context, path, dir string) (*Store, error) {
	target := filepath.Join(dir, "copy.db")
	err := vacuumInto(ctx, path, target)
	if err == nil {
		var s *Store
		if s, err = Open(ctx, target); err == nil {
			s.CorruptCopy = "" // only the copy was set aside, the owner has nothing to fix
			return s, nil
		}
	}
	if !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("cannot use a copy of the database, starting with an empty one", "error", err)
	}
	return Open(ctx, filepath.Join(dir, "empty.db"))
}

func vacuumInto(ctx context.Context, path, target string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		return err
	}
	query := url.Values{}
	query.Set("mode", "ro")
	query.Set("_pragma", "busy_timeout(5000)")
	// Without a WAL file everything is in the main file. "immutable" then stops
	// SQLite from creating -wal and -shm files next to the original.
	if _, err := os.Stat(abs + "-wal"); errors.Is(err, fs.ErrNotExist) {
		query.Set("immutable", "1")
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: query.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, "VACUUM INTO ?", target)
	return err
}
