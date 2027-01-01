package blocker

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	maxBlocks  = 1000
	maxAllowed = 200
	maxPerHour = 20
	maxPorts   = 100
	longest    = 7 * 24 * time.Hour

	blocksFile  = "blocks.json"
	allowedFile = "allowed.json"
)

// saved is what must survive a restart. Addresses are written as in network.
type saved struct {
	Blocks map[string]time.Time `json:"blocks"`
	Recent []time.Time          `json:"recent"` // when blocks were made, for the limit
	Ports  []model.ClosedPort   `json:"ports"`
}

func (s *saved) empty() bool { return len(s.Blocks) == 0 && len(s.Ports) == 0 }

// state holds the lists. Its methods decide, they change no rules.
type state struct {
	dir     string
	pinned  []string
	allowed []string
	saved
	now func() time.Time
	own func() ([]net.Addr, error) // addresses of this server
}

// network is how an address is kept: IPv6 as its /64.
func network(ip netip.Addr) string { return model.Network(ip.Unmap().String()) }

func parseIP(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() {
		return ip, BadRequest
	}
	return ip.Unmap(), nil
}

// ParsePinned reads the addresses of the owner, separated by spaces or lines.
func ParsePinned(text string) ([]string, error) {
	pinned := []string{}
	for _, word := range strings.Fields(strings.ReplaceAll(text, ",", " ")) {
		ip, err := parseIP(word)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(pinned, ip.String()) {
			pinned = append(pinned, ip.String())
		}
	}
	if len(pinned) == 0 {
		return nil, errors.New("no address")
	}
	return pinned, nil
}

func (s *state) load() error {
	if err := readJSON(filepath.Join(s.dir, blocksFile), &s.saved); err != nil {
		return err
	}
	if s.Blocks == nil {
		s.Blocks = map[string]time.Time{}
	}
	return readJSON(filepath.Join(s.dir, allowedFile), &s.allowed)
}

func readJSON(path string, target any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(data, target)
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	return nil
}

// writeJSON replaces the file as a whole or not at all.
func writeJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.Create(path + ".new")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func (s *state) save() error {
	return errors.Join(writeJSON(filepath.Join(s.dir, blocksFile), s.saved), writeJSON(filepath.Join(s.dir, allowedFile), s.allowed))
}

// copied is for going back when the rules could not be changed.
func (s *state) copied() state {
	old := *s
	old.Blocks, old.Recent, old.allowed = maps.Clone(s.Blocks), slices.Clone(s.Recent), slices.Clone(s.allowed)
	old.Ports = slices.Clone(s.Ports)
	return old
}

// clockSet is before this program was written: an earlier time means that the
// clock of the server was not set yet, as happens for a moment after a start.
var clockSet = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// forget drops what has ended. A block that is longer than the longest one was
// made while the clock was wrong; then it returns true, to be saved, because
// otherwise its time would begin again after every restart.
func (s *state) forget() (shortened bool) {
	now := s.now()
	for ip, until := range s.Blocks {
		if !until.After(now) {
			delete(s.Blocks, ip)
		} else if until.Sub(now) > longest && now.After(clockSet) {
			s.Blocks[ip] = now.Add(longest)
			shortened = true
		}
	}
	s.Recent = slices.DeleteFunc(s.Recent, func(at time.Time) bool { return now.Sub(at).Abs() >= time.Hour })
	return shortened
}

// change does one operation on the lists.
func (s *state) change(r Request) error {
	if s.forget() {
		if err := s.save(); err != nil {
			return err
		}
	}
	if r.Op == OpClose || r.Op == OpOpen {
		return s.changePort(r)
	}
	if r.ClosedPort != (model.ClosedPort{}) || (r.For != "") != (r.Op == OpBlock) || (r.IP == "") != (r.Op == OpList) {
		return BadRequest
	}
	if r.Op == OpList {
		return nil
	}
	ip, err := parseIP(strings.TrimSuffix(r.IP, "/64")) // so are they listed
	if err != nil {
		return err
	}
	switch r.Op {
	case OpBlock:
		return s.block(ip, Durations[r.For])
	case OpUnblock:
		delete(s.Blocks, network(ip))
	case OpAllow:
		if slices.Contains(s.allowed, network(ip)) {
			return nil
		}
		if len(s.allowed) >= maxAllowed {
			return Full
		}
		delete(s.Blocks, network(ip))
		s.allowed = append(s.allowed, network(ip))
	case OpDisallow:
		if s.isPinned(ip) {
			return IsPinned
		}
		s.allowed = slices.DeleteFunc(s.allowed, func(a string) bool { return a == network(ip) })
	default:
		return BadRequest
	}
	return nil
}

// changePort: a closed port has no end, because a database that opens by itself
// after a week is worse than one that stays closed.
func (s *state) changePort(r Request) error {
	p := r.ClosedPort
	if r.IP != "" || r.For != "" || p.Port < 1 || p.Port > 65535 || p.Proto != "tcp" && p.Proto != "udp" {
		return BadRequest
	}
	if r.Op == OpOpen {
		s.Ports = slices.DeleteFunc(s.Ports, func(other model.ClosedPort) bool { return other == p })
		return nil
	}
	switch {
	case p.Proto == "tcp" && p.Port == 22:
		return IsSSH // the bot knows when SSH is on another port, this process does not
	case slices.Contains(s.Ports, p):
		return nil
	case len(s.Ports) >= maxPorts:
		return Full
	}
	s.Ports = append(s.Ports, p)
	return nil
}

func (s *state) isPinned(ip netip.Addr) bool {
	return slices.ContainsFunc(s.pinned, func(p string) bool { return model.Network(p) == network(ip) })
}

func (s *state) block(ip netip.Addr, length time.Duration) error {
	if length == 0 {
		return BadRequest
	}
	if !model.Outside(ip) {
		return NotPublic
	}
	isOwn, err := s.isOwn(ip)
	if err != nil {
		return err
	}
	_, blocked := s.Blocks[network(ip)]
	switch {
	case isOwn:
		return OwnAddress
	case s.isPinned(ip):
		return IsPinned
	case slices.Contains(s.allowed, network(ip)):
		return IsAllowed
	case blocked:
		return Already
	case len(s.Blocks) >= maxBlocks:
		return Full
	case len(s.Recent) >= maxPerHour:
		return TooMany
	}
	s.Blocks[network(ip)] = s.now().Add(length)
	s.Recent = append(s.Recent, s.now())
	return nil
}

func (s *state) isOwn(ip netip.Addr) (bool, error) {
	own, err := s.own()
	if err != nil {
		return false, fmt.Errorf("read the addresses of this server: %w", err)
	}
	return slices.ContainsFunc(own, func(a net.Addr) bool {
		prefix, err := netip.ParsePrefix(a.String())
		return err == nil && network(prefix.Addr()) == network(ip)
	}), nil
}

func (s *state) lists() Lists {
	l := Lists{Blocked: []Block{}, Allowed: append([]string{}, s.allowed...), Pinned: append([]string{}, s.pinned...),
		Ports: append([]model.ClosedPort{}, s.Ports...)}
	for ip, until := range s.Blocks {
		l.Blocked = append(l.Blocked, Block{ip, until})
	}
	slices.SortFunc(l.Ports, func(a, b model.ClosedPort) int { return cmp.Or(a.Port-b.Port, strings.Compare(a.Proto, b.Proto)) })
	slices.SortFunc(l.Blocked, func(a, b Block) int {
		if c := b.Until.Compare(a.Until); c != 0 {
			return c
		}
		return strings.Compare(a.IP, b.IP)
	})
	return l
}
