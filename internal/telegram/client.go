// Package telegram is our own small client of the Telegram Bot API. It knows
// only the methods that the bot needs, talks to api.telegram.org alone, and
// never lets the bot token, which is part of every address, reach an error.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	apiAddress    = "https://api.telegram.org"
	connectTime   = 10 * time.Second
	requestTime   = 30 * time.Second
	pollSeconds   = 50 // how long Telegram holds getUpdates open
	pollTime      = (pollSeconds + 20) * time.Second
	maxAnswer     = 8 << 20
	maxRetries    = 3
	firstPause    = time.Second
	maxRetryAfter = 60 * time.Second
	day           = 24 * 60 * 60 // seconds, keeps a silly retry_after from overflowing
)

var (
	// ErrToken means that Telegram does not know the token.
	ErrToken = errors.New("telegram does not accept the token")
	// ErrConflict means that the token is used somewhere else, too.
	ErrConflict = errors.New("the token is used somewhere else")

	errForm     = errors.New("the token does not look like digits:letters")
	errConnect  = errors.New("cannot connect")
	errBroken   = errors.New("the connection broke or took too long")
	errAnswer   = errors.New("unexpected answer")
	errTooLarge = errors.New("answer is too large")
)

var tokenForm = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

// Error is a refusal other than ErrToken and ErrConflict.
type Error struct {
	Code        int
	Description string
	RetryAfter  time.Duration // set with code 429
}

func (e *Error) Error() string { return fmt.Sprintf("status %d: %s", e.Code, e.Description) }

// Client talks to the Bot API as one bot.
type Client struct {
	base  string // replaced by tests
	agent string
	http  *http.Client
	wait  func(ctx context.Context, pause time.Duration) error
	// The token lives only inside these functions: fmt prints a function as a
	// number, so no way of printing the client can show it.
	address func(base, method string) string
	redact  func(text string) string
}

// New returns a client. The error does not repeat the token.
func New(token, version string) (*Client, error) {
	if !tokenForm.MatchString(token) {
		return nil, errForm
	}
	return &Client{
		base:  apiAddress,
		agent: "ServerQalqon/" + version,
		wait:  sleep,
		http: &http.Client{
			// Proxy stays nil: the environment must not send the token elsewhere.
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: connectTime}).DialContext,
				TLSHandshakeTimeout: connectTime,
				ForceAttemptHTTP2:   true,
				IdleConnTimeout:     requestTime,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		address: func(base, method string) string { return base + "/bot" + token + "/" + method },
		redact:  func(text string) string { return strings.ReplaceAll(text, token, "***") },
	}, nil
}

func sleep(ctx context.Context, pause time.Duration) error {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// call runs one method and repeats it when that helps. result may be nil.
func (c *Client) call(ctx context.Context, method string, params, result any) error {
	body, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("telegram: %s: %w", method, err)
	}
	for try := 0; ; try++ {
		err = c.once(ctx, method, body, result)
		if err == nil {
			return nil
		}
		pause, again := retryPause(method, err, try)
		if !again || try == maxRetries || ctx.Err() != nil {
			break
		}
		if err = c.wait(ctx, pause); err != nil {
			break
		}
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return fmt.Errorf("telegram: %s: %w", method, err)
}

// retryPause tells whether to repeat. getUpdates is never repeated here, the
// bot has its own loop. sendMessage is not repeated after a broken connection:
// Telegram may have the message already, and the owner would get it twice.
// After a 5xx it is repeated, as a lost message is worse than that rare double.
func retryPause(method string, err error, try int) (time.Duration, bool) {
	if method == "getUpdates" {
		return 0, false
	}
	pause := firstPause << try
	var refusal *Error
	switch {
	case errors.As(err, &refusal):
		if refusal.Code == http.StatusTooManyRequests {
			return max(pause, refusal.RetryAfter), refusal.RetryAfter <= maxRetryAfter
		}
		return pause, refusal.Code >= 500
	case errors.Is(err, errConnect):
		return pause, true
	case errors.Is(err, errBroken):
		return pause, method != "sendMessage"
	}
	return 0, false
}

// once sends one request. No error of net/http leaves it, not even wrapped:
// they contain the address, and with it the token.
func (c *Client) once(ctx context.Context, method string, body []byte, result any) error {
	limit := requestTime
	if method == "getUpdates" {
		limit = pollTime
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address(c.base, method), bytes.NewReader(body))
	if err != nil {
		return errConnect
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", c.agent)
	reply, err := c.http.Do(request)
	if err != nil {
		var network *net.OpError
		if errors.As(err, &network) && network.Op == "dial" {
			return errConnect // nothing was sent
		}
		return errBroken
	}
	defer reply.Body.Close()
	data, err := io.ReadAll(io.LimitReader(reply.Body, maxAnswer+1))
	return c.read(reply.StatusCode, data, err, result)
}

func (c *Client) read(status int, data []byte, readErr error, result any) error {
	var answer struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Code        int             `json:"error_code"`
		Description string          `json:"description"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	parseErr := json.Unmarshal(data, &answer)
	if status == http.StatusOK {
		switch {
		case readErr != nil:
			return errBroken
		case len(data) > maxAnswer:
			return errTooLarge
		case parseErr != nil:
			return errAnswer
		case answer.OK:
			if result != nil && json.Unmarshal(answer.Result, result) != nil {
				return errAnswer
			}
			return nil
		}
	}
	// A refusal. Its status counts even when the body is cut or not JSON.
	code := answer.Code
	if code == 0 {
		code = status
	}
	switch {
	// ErrToken stops the bot for good, so only the Bot API itself may say it and
	// not the error page of a broken server in front of it.
	case parseErr == nil && (answer.Code == http.StatusUnauthorized || answer.Code == http.StatusNotFound):
		return ErrToken
	case code == http.StatusConflict:
		return ErrConflict
	}
	seconds := min(max(answer.Parameters.RetryAfter, 0), day)
	return &Error{
		Code:        code,
		Description: model.CleanName(c.redact(answer.Description)),
		RetryAfter:  time.Duration(seconds) * time.Second,
	}
}
