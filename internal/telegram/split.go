package telegram

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// maxUnits is Telegram's limit for a message, counted after it has parsed the
// HTML. We count UTF-16 units, which is never less than the characters.
const maxUnits = 4096

// token is a piece that must not be cut: a tag, an entity or one character.
type token struct {
	raw     string
	units   int    // 0 for a tag
	char    rune   // what is shown, 0 for a tag
	tag     string // the name of a tag, "" for text
	closing bool
}

// Split cuts a text in Telegram's HTML into messages that are not too long.
// Tags that are open at a cut are closed there and opened again. Whitespace
// stays, Telegram trims it. A part with nothing to read is left out.
func Split(html string) []string {
	var parts []string
	var open []token
	for rest := tokenize(html); len(rest) > 0; {
		n := cutPoint(rest)
		var part strings.Builder
		for _, t := range open {
			part.WriteString(t.raw)
		}
		visible := false
		for _, t := range rest[:n] {
			part.WriteString(t.raw)
			open = track(open, t)
			visible = visible || (t.tag == "" && !unicode.IsSpace(t.char))
		}
		for i := len(open) - 1; i >= 0; i-- {
			part.WriteString("</" + open[i].tag + ">")
		}
		if visible {
			parts = append(parts, part.String())
		}
		rest = rest[n:]
	}
	return parts
}

// cutPoint says how many tokens go into the next part. It prefers an empty
// line, then a line end, then a space, but not so early that the part would be
// less than half full.
func cutPoint(tokens []token) int {
	units, emptyLine, lineEnd, space := 0, 0, 0, 0
	var last rune
	for i, t := range tokens {
		if units+t.units > maxUnits {
			for _, better := range []int{emptyLine, lineEnd, space, i} {
				if better > 0 {
					return adjust(tokens, better)
				}
			}
		}
		units += t.units
		if units >= maxUnits/2 {
			switch {
			case t.char == '\n' && last == '\n':
				emptyLine, lineEnd = i+1, i+1
			case t.char == '\n':
				lineEnd = i + 1
			case t.char == ' ':
				space = i + 1
			}
		}
		if t.tag == "" {
			last = t.char
		}
	}
	return len(tokens)
}

// adjust moves a cut next to tags, so that no part gets an empty pair.
func adjust(tokens []token, n int) int {
	for n < len(tokens) && tokens[n].closing {
		n++
	}
	for n > 1 && tokens[n-1].tag != "" && !tokens[n-1].closing {
		n--
	}
	return n
}

// track keeps the list of the tags that are open after t.
func track(open []token, t token) []token {
	switch {
	case t.tag == "":
	case !t.closing:
		return append(open, t)
	case len(open) > 0 && open[len(open)-1].tag == t.tag:
		return open[:len(open)-1]
	}
	return open
}

func tokenize(html string) []token {
	var tokens []token
	for len(html) > 0 {
		t, ok := readTag(html)
		if !ok {
			t, ok = readEntity(html)
		}
		if !ok {
			char, size := utf8.DecodeRuneInString(html)
			t = token{raw: html[:size], char: char, units: utf16.RuneLen(char)}
		}
		tokens = append(tokens, t)
		html = html[len(t.raw):]
	}
	return tokens
}

// readTag reads <name ...> or </name>. A ">" inside quotes does not end it, and
// a "<" outside them means that the first one was not a tag.
func readTag(s string) (token, bool) {
	name, closing := strings.CutPrefix(s, "</")
	if !closing {
		var opening bool
		if name, opening = strings.CutPrefix(s, "<"); !opening {
			return token{}, false
		}
	}
	length := 0
	for length < len(name) && (name[length] >= 'a' && name[length] <= 'z' || length > 0 && name[length] == '-') {
		length++
	}
	if length == 0 {
		return token{}, false
	}
	quoted := false
	for i := len(s) - len(name) + length; i < len(s); i++ {
		switch {
		case s[i] == '"':
			quoted = !quoted
		case s[i] == '<' && !quoted:
			return token{}, false
		case s[i] == '>' && !quoted:
			return token{raw: s[:i+1], tag: name[:length], closing: closing}, true
		}
	}
	return token{}, false
}

// readEntity knows what Telegram knows: four names and numbers.
func readEntity(s string) (token, bool) {
	end := strings.IndexByte(s[:min(len(s), 12)], ';')
	if s[0] != '&' || end < 0 {
		return token{}, false
	}
	var char rune
	switch name := s[1:end]; name {
	case "lt":
		char = '<'
	case "gt":
		char = '>'
	case "amp":
		char = '&'
	case "quot":
		char = '"'
	default:
		digits, ok := strings.CutPrefix(name, "#")
		base := 10
		if hex, isHex := strings.CutPrefix(digits, "x"); isHex {
			digits, base = hex, 16
		}
		number, err := strconv.ParseUint(digits, base, 32)
		if !ok || err != nil || !utf8.ValidRune(rune(number)) {
			return token{}, false
		}
		char = rune(number)
	}
	return token{raw: s[:end+1], char: char, units: utf16.RuneLen(char)}, true
}
