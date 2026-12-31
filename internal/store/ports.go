package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// KnownPort is a port that can be reached from outside.
type KnownPort struct {
	Proto   string // "tcp" or "udp"
	Port    int
	Process string // "" when the owner was not found
}

// same: the owner of a port is not found at every scan.
func (p KnownPort) same(other KnownPort) bool {
	return p.Proto == other.Proto && p.Port == other.Port &&
		(p.Process == other.Process || p.Process == "" || other.Process == "")
}

const (
	portsBaseline = "ports_baseline" // in settings: time of the first scan
	portsAddress  = "public"         // the address itself changes too often
)

// SyncPorts remembers the open ports of a complete scan and returns the new
// ones. What the first scan sees is usual. A later port counts as new when two
// scans in a row see it, so a short test of the owner makes no noise.
func (s *Store) SyncPorts(ctx context.Context, now time.Time, open []KnownPort) ([]KnownPort, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // does nothing after Commit
	baseline, err := readBaseline(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) {
		if err := startBaseline(ctx, tx, now, open); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	if err != nil {
		return nil, err
	}
	usual, seen, err := readPorts(ctx, tx, baseline)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM known_ports WHERE first_seen > ?", baseline); err != nil {
		return nil, err
	}
	fresh := []KnownPort{}
	for _, p := range open {
		if containsPort(usual, p) {
			continue
		}
		// Later than the baseline even when the clock was set back.
		if err := savePort(ctx, tx, p, max(now.Unix(), baseline+1)); err != nil {
			return nil, err
		}
		if containsPort(seen, p) {
			fresh = append(fresh, p)
		}
	}
	return fresh, tx.Commit()
}

func readBaseline(ctx context.Context, tx *sql.Tx) (int64, error) {
	var text string
	if err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", portsBaseline).Scan(&text); err != nil {
		return 0, err
	}
	return strconv.ParseInt(text, 10, 64)
}

func startBaseline(ctx context.Context, tx *sql.Tx, now time.Time, open []KnownPort) error {
	for _, p := range open {
		if err := savePort(ctx, tx, p, now.Unix()); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?)", portsBaseline, strconv.FormatInt(now.Unix(), 10))
	return err
}

// The ports are indexed by protocol and number, because a user of the server
// can open thousands of them.
type portIndex map[KnownPort][]KnownPort

func containsPort(index portIndex, p KnownPort) bool {
	for _, other := range index[KnownPort{Proto: p.Proto, Port: p.Port}] {
		if p.same(other) {
			return true
		}
	}
	return false
}

func readPorts(ctx context.Context, tx *sql.Tx, baseline int64) (usual, seen portIndex, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT proto, port, process, first_seen FROM known_ports")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	usual, seen = portIndex{}, portIndex{}
	for rows.Next() {
		var p KnownPort
		var first int64
		if err := rows.Scan(&p.Proto, &p.Port, &p.Process, &first); err != nil {
			return nil, nil, err
		}
		key, index := KnownPort{Proto: p.Proto, Port: p.Port}, usual
		if first > baseline {
			index = seen
		}
		index[key] = append(index[key], p)
	}
	return usual, seen, rows.Err()
}

func savePort(ctx context.Context, tx *sql.Tx, p KnownPort, firstSeen int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO known_ports (proto, address, port, process, first_seen)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, p.Proto, portsAddress, p.Port, p.Process, firstSeen)
	return err
}
