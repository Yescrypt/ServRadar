// Package blocker closes the server for single addresses, and single ports for
// everybody outside, and only when the owner has switched that on at the server itself. It runs as a user of its own
// whose only right is to change the network rules, and it touches no rules but
// those in its own nftables table. What may not be blocked is decided here, not
// in the bot: a broken-in bot must not be able to lock the owner out.
package blocker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// DefaultSocket is where systemd opens the socket. Without it blocking is off.
const DefaultSocket = "/run/serverqalqon/blocker.sock"

// The protocol is that of the collector: one connection, one Request, which ends
// when the client closes its writing side, and one Answer.
const (
	protocolVersion = 1
	maxRequestSize  = 1 << 10
	maxAnswerSize   = 1 << 20
)

// The operations. Every one answers with the lists as they are afterwards.
const (
	OpList     = "list"
	OpBlock    = "block"
	OpUnblock  = "unblock"
	OpAllow    = "allow" // never block it
	OpDisallow = "disallow"
	OpClose    = "close" // a port, until it is opened again
	OpOpen     = "open"  // only takes back a close
)

// Durations are the only ones that can be asked for: no address is blocked for ever.
var Durations = map[string]time.Duration{"hour": time.Hour, "day": 24 * time.Hour, "week": 7 * 24 * time.Hour}

// Request is what a client sends.
type Request struct {
	V   int    `json:"v"`
	Op  string `json:"op"`
	IP  string `json:"ip,omitempty"`
	For string `json:"for,omitempty"` // a name in Durations, only to block
	// Before is when the client stops waiting. A request that stayed in the queue
	// of a broken blocker must not be carried out later.
	Before           time.Time `json:"before,omitzero"`
	model.ClosedPort           // only to close and open
}

// Lists is what is blocked and what never will be.
type Lists struct {
	Blocked []Block            `json:"blocked"` // the newest first
	Allowed []string           `json:"allowed"`
	Pinned  []string           `json:"pinned"` // allowed, and only root can change that
	Ports   []model.ClosedPort `json:"ports"`
}

// Block is one closed address. IP is a whole /64 when it is IPv6, because its
// owner can take any address in there.
type Block struct {
	IP    string    `json:"ip"`
	Until time.Time `json:"until"`
}

// Answer is what comes back.
type Answer struct {
	V     int    `json:"v"`
	Error string `json:"error,omitempty"`
	Lists Lists  `json:"lists"`
}

// Refusal is a reason why the blocker did not do something. Its text is a code.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// The refusals.
const (
	BadRequest = Refusal("bad_request")
	NotPublic  = Refusal("not_public")
	OwnAddress = Refusal("own")
	IsPinned   = Refusal("pinned")
	IsAllowed  = Refusal("allowed")
	IsSSH      = Refusal("ssh")
	Already    = Refusal("already") // blocks are not made longer
	Full       = Refusal("full")
	TooMany    = Refusal("too_many") // in the last hour
	Failed     = Refusal("failed")   // the details are in the log of the blocker
)

// Refusals are all of them.
var Refusals = []Refusal{BadRequest, NotPublic, OwnAddress, IsPinned, IsAllowed, IsSSH, Already, Full, TooMany, Failed}

// ErrOff means that blocking was never switched on.
var ErrOff = errors.New("blocking is off")

// Ask sends one request.
func Ask(ctx context.Context, socket string, r Request) (Lists, error) {
	var dialer net.Dialer
	conn, err := dialer.DialUnix(ctx, "unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if errors.Is(err, fs.ErrNotExist) {
		return Lists{}, ErrOff
	}
	if err != nil {
		return Lists{}, fmt.Errorf("reach the blocker: %w", err)
	}
	defer conn.Close()
	// Reading knows nothing about ctx; closing the connection wakes it up.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	r.V = protocolVersion
	r.Before, _ = ctx.Deadline()
	data, err := json.Marshal(r)
	if err != nil {
		return Lists{}, err
	}
	if _, err := conn.Write(data); err != nil {
		return Lists{}, fmt.Errorf("ask the blocker: %w", err)
	}
	if err := conn.CloseWrite(); err != nil {
		return Lists{}, fmt.Errorf("ask the blocker: %w", err)
	}
	var answer Answer
	if err := json.NewDecoder(io.LimitReader(conn, maxAnswerSize)).Decode(&answer); err != nil {
		return Lists{}, fmt.Errorf("read the answer of the blocker: %w", err)
	}
	if answer.V != protocolVersion {
		return Lists{}, fmt.Errorf("the blocker speaks version %d", answer.V)
	}
	if answer.Error != "" {
		return Lists{}, Refusal(answer.Error)
	}
	return answer.Lists, nil
}

func parseRequest(data []byte) (Request, error) {
	var r Request
	if len(data) > maxRequestSize {
		return r, errors.New("request too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&r); err != nil {
		return r, errors.New("request is not understood") // the text could quote the request
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return r, errors.New("something follows the request")
	}
	if r.V != protocolVersion {
		return r, errors.New("unsupported protocol version")
	}
	return r, nil
}
