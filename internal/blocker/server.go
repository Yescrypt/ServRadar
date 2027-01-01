package blocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/unixsocket"
)

const (
	// Another program may empty all rules at any time, for example a restart of
	// nftables.service. Then the blocks are back after this.
	renewEvery  = time.Minute
	talkTimeout = 5 * time.Second
)

// server does one thing after another, so nothing needs a lock.
type server struct {
	state
	botUID uint32
	apply  func(ctx context.Context, script string) error
}

// Run answers requests on the socket from systemd until ctx ends. systemd names
// the folder for the lists and the one with the addresses of the owner.
func Run(ctx context.Context, botUser, stateDir, credentials string) error {
	if stateDir == "" || credentials == "" {
		return errors.New("STATE_DIRECTORY or CREDENTIALS_DIRECTORY is not set, the blocker is started by systemd")
	}
	uid, err := unixsocket.LookupUID(botUser)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(filepath.Join(credentials, "pinned"))
	if err != nil {
		return err
	}
	pinned, err := ParsePinned(string(text))
	if err != nil {
		return fmt.Errorf("read the addresses that are never blocked: %w", err)
	}
	listener, err := unixsocket.Listen()
	if err != nil {
		return err
	}
	s := server{state: state{dir: stateDir, pinned: pinned, now: time.Now, own: net.InterfaceAddrs}, botUID: uid, apply: runNFT}
	if err := s.load(); err != nil {
		return err
	}
	s.unblockPinned()
	return s.serve(ctx, listener)
}

// unblockPinned: the owner may have pinned an address because it was blocked.
func (s *server) unblockPinned() {
	for _, p := range s.pinned {
		if ip, err := parseIP(p); err == nil {
			delete(s.Blocks, network(ip))
		}
	}
}

func (s *server) serve(ctx context.Context, listener *net.UnixListener) error {
	defer listener.Close()
	defer context.AfterFunc(ctx, func() { listener.Close() })()
	var renewed time.Time
	hadRules := true // perhaps before the start
	for {
		if age := time.Since(renewed); age >= renewEvery {
			if s.forget() {
				if err := s.save(); err != nil {
					slog.Error("the lists could not be saved", "error", err)
				}
			}
			if !s.empty() || hadRules {
				if err := s.apply(ctx, script(s.saved, s.pinned, s.now())); err != nil && ctx.Err() == nil {
					slog.Error("the blocks could not be renewed", "error", err)
				} else {
					hadRules = !s.empty()
				}
			}
			renewed = time.Now()
		}
		if err := listener.SetDeadline(renewed.Add(renewEvery)); err != nil && ctx.Err() == nil {
			return err
		}
		conn, err := listener.AcceptUnix()
		switch {
		case ctx.Err() != nil:
			if err == nil {
				conn.Close()
			}
			return nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			continue
		case err != nil:
			return fmt.Errorf("accept connection: %w", err)
		}
		s.talk(ctx, conn)
		hadRules = hadRules || !s.empty()
	}
}

func (s *server) talk(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	uid, err := unixsocket.PeerUID(conn)
	if err != nil || uid != 0 && uid != s.botUID {
		slog.Warn("connection refused", "uid", uid, "error", err)
		return
	}
	if err := conn.SetDeadline(time.Now().Add(talkTimeout)); err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxRequestSize+1))
	if err != nil {
		slog.Warn("bad request", "error", err)
		return
	}
	answer := Answer{V: protocolVersion}
	if err := s.answer(ctx, data); err != nil {
		refusal := Failed
		if !errors.As(err, &refusal) {
			slog.Error("the request failed", "error", err)
		}
		answer.Error = refusal.Error()
	} else {
		answer.Lists = s.lists()
	}
	encoded, err := json.Marshal(answer)
	if err == nil {
		// Changing the rules may have taken longer than the talk.
		_ = conn.SetDeadline(time.Now().Add(talkTimeout))
		_, err = conn.Write(encoded)
	}
	if err != nil {
		slog.Warn("answer not delivered", "error", err)
	}
}

// answer does what was asked, completely or not at all. Even for a list the
// rules are made again: what it shows is then true.
func (s *server) answer(ctx context.Context, data []byte) error {
	r, err := parseRequest(data)
	if err != nil {
		slog.Warn("bad request", "error", err)
		return BadRequest
	}
	if !r.Before.IsZero() && s.now().After(r.Before) {
		slog.Warn("a request came too late", "op", r.Op)
		return Failed
	}
	old := s.copied()
	if err := s.change(r); err != nil {
		if r.Op == OpBlock {
			slog.Warn("not blocked", "ip", r.IP, "error", err)
		} else if r.Op == OpClose {
			slog.Warn("not closed", "port", r.Port, "proto", r.Proto, "error", err)
		}
		return err
	}
	if r.Op != OpList {
		if err = s.save(); err != nil && (r.Op == OpUnblock || r.Op == OpOpen) {
			// A full disk must not keep anybody out. At worst it is closed again
			// after a restart.
			slog.Error("the lists could not be saved", "error", err)
			err = nil
		}
	}
	if err == nil {
		err = s.apply(ctx, script(s.saved, s.pinned, s.now()))
	}
	if err != nil {
		s.state = old
		if r.Op != OpList {
			err = errors.Join(err, s.save())
		}
		return err
	}
	if r.Op != OpList {
		slog.Info("the lists were changed", "op", r.Op, "ip", r.IP, "for", r.For, "port", r.Port, "proto", r.Proto, "blocked", len(s.Blocks), "closed", len(s.Ports))
	}
	return nil
}
