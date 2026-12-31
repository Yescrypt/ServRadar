// Package logging creates the program's logger.
// It hides anything that looks like a Telegram token, because tokens travel
// inside request URLs and so end up in error texts.
package logging

import (
	"io"
	"log/slog"
	"regexp"
)

// %3A is the colon as written inside an encoded URL.
var tokenPattern = regexp.MustCompile(`[0-9]{6,}(?::|%3[Aa])[A-Za-z0-9_-]{20,}`)

// New returns a text logger with UTC times that writes to w.
func New(w io.Writer) *slog.Logger {
	options := &slog.HandlerOptions{ReplaceAttr: useUTC}
	return slog.New(slog.NewTextHandler(HideTokens(w), options))
}

// HideTokens filters everything written to w. Each Write is checked on its
// own, so a text must be written in one piece.
func HideTokens(w io.Writer) io.Writer {
	return hideTokens{w}
}

func useUTC(_ []string, attr slog.Attr) slog.Attr {
	if attr.Value.Kind() == slog.KindTime {
		attr.Value = slog.TimeValue(attr.Value.Time().UTC())
	}
	return attr
}

// For logs this sees the finished line, so the message, attributes, groups
// and errors are all covered by one check.
type hideTokens struct {
	out io.Writer
}

func (h hideTokens) Write(p []byte) (int, error) {
	clean := tokenPattern.ReplaceAll(p, []byte("[token hidden]"))
	if _, err := h.out.Write(clean); err != nil {
		return 0, err
	}
	// The caller counts its own bytes, not the shortened ones.
	return len(p), nil
}
