package logging

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Built at run time so that secret scanners do not flag the test.
var (
	secret = strings.Repeat("Ab_-9", 7)
	token  = strings.Repeat("1", 9) + ":" + secret
)

func TestTokenHidden(t *testing.T) {
	apiURL := "https://api.telegram.org/bot" + token + "/getMe"
	urlErr := &url.Error{Op: "Get", URL: apiURL, Err: errors.New("timeout")}

	tests := []struct {
		name string
		log  func(*slog.Logger)
	}{
		{"message", func(l *slog.Logger) { l.Info("token " + token) }},
		{"attribute", func(l *slog.Logger) { l.Info("x", "url", apiURL) }},
		{"group", func(l *slog.Logger) { l.WithGroup("g").Info("x", slog.Group("h", "t", token)) }},
		{"with", func(l *slog.Logger) { l.With("t", token).Info("x") }},
		{"wrapped error", func(l *slog.Logger) { l.Error("x", "err", fmt.Errorf("send: %w", urlErr)) }},
		{"encoded colon", func(l *slog.Logger) { l.Info(strings.Replace(token, ":", "%3A", 1)) }},
		{"lower case encoded colon", func(l *slog.Logger) { l.Info(strings.Replace(token, ":", "%3a", 1)) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			test.log(New(&out))
			got := out.String()
			if strings.Contains(got, secret) || !strings.Contains(got, "[token hidden]") {
				t.Errorf("token not hidden: %s", got)
			}
		})
	}
}

func TestOrdinaryTextUnchanged(t *testing.T) {
	var out bytes.Buffer
	New(&out).Info("x", "at", "09:00", "addr", "127.0.0.1:8080")
	for _, want := range []string{"at=09:00", "addr=127.0.0.1:8080"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q in %s", want, out.String())
		}
	}
}

func TestTimeIsUTC(t *testing.T) {
	var out bytes.Buffer
	local := time.Date(2026, 1, 2, 12, 0, 0, 0, time.FixedZone("UZT", 5*60*60))
	New(&out).Info("x", "when", local)
	got := out.String()
	if !strings.Contains(got, "when=2026-01-02T07:00:00.000Z") {
		t.Errorf("attribute time not in UTC: %s", got)
	}
	first, _, _ := strings.Cut(got, " ")
	if !strings.HasSuffix(first, "Z") {
		t.Errorf("record time not in UTC: %s", first)
	}
}

func TestWriteReturnsOriginalLength(t *testing.T) {
	var out bytes.Buffer
	n, err := hideTokens{&out}.Write([]byte(token))
	if err != nil || n != len(token) {
		t.Errorf("got %d, %v; want %d, nil", n, err, len(token))
	}
}
