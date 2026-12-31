package telegram

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

// shown is the text without tags, and its length as Telegram counts it.
func shown(html string) (string, int) {
	var text strings.Builder
	units := 0
	for _, t := range tokenize(html) {
		if t.tag == "" {
			text.WriteRune(t.char)
			units += t.units
		}
	}
	return text.String(), units
}

func balanced(html string) bool {
	var open []token
	for _, t := range tokenize(html) {
		if t.closing && (len(open) == 0 || open[len(open)-1].tag != t.tag) {
			return false
		}
		open = track(open, t)
	}
	return len(open) == 0
}

func checkSplit(t *testing.T, html string) {
	t.Helper()
	var joined strings.Builder
	for _, part := range Split(html) {
		text, units := shown(part)
		if units > maxUnits || strings.TrimSpace(text) == "" {
			t.Fatal("bad part length", units)
		}
		if balanced(html) && !balanced(part) {
			t.Fatalf("unbalanced: %q", part)
		}
		joined.WriteString(text)
	}
	want, _ := shown(html)
	// Only whitespace may get lost, in parts with nothing else.
	if strings.Join(strings.Fields(joined.String()), "") != strings.Join(strings.Fields(want), "") {
		t.Fatal("text changed")
	}
}

// build makes balanced HTML, long enough to need several parts.
func build(random *rand.Rand) string {
	pieces := []string{"a", "word ", "\n", "\n\n", "&amp;", "&lt;", "&#128512;", "😀", "ў", " ", "x > y"}
	tags := []string{"<b>", "<i>", "<code>", "<pre>", `<a href="https://x/?a=>&amp;b">`}
	var out strings.Builder
	var open []string
	for range random.IntN(6000) {
		switch n := random.IntN(20); {
		case n == 0 && len(open) < 3:
			tag := tags[random.IntN(len(tags))]
			out.WriteString(tag)
			open = append(open, strings.Fields(strings.Trim(tag, "<>"))[0])
		case n == 1 && len(open) > 0:
			out.WriteString("</" + open[len(open)-1] + ">")
			open = open[:len(open)-1]
		default:
			out.WriteString(pieces[random.IntN(len(pieces))])
		}
	}
	for i := len(open) - 1; i >= 0; i-- {
		out.WriteString("</" + open[i] + ">")
	}
	return out.String()
}

func TestSplitProperty(t *testing.T) {
	for seed := range uint64(100) {
		checkSplit(t, build(rand.New(rand.NewPCG(seed, 1))))
	}
}

func TestSplit(t *testing.T) {
	x := func(n int) string { return strings.Repeat("x", n) }
	tests := []struct {
		name, in string
		want     []string
	}{
		{"empty", " \n", nil},
		{"short", "<b>a</b>", []string{"<b>a</b>"}},
		{"exact", x(4096), []string{x(4096)}},
		{"hard", x(4097), []string{x(4096), "x"}},
		{"empty line first", x(3000) + "\n\n" + x(500) + "\n" + x(900), []string{x(3000) + "\n\n", x(500) + "\n" + x(900)}},
		{"line end", x(4000) + "\n" + x(900), []string{x(4000) + "\n", x(900)}},
		{"entity", x(4095) + "&#128512;", []string{x(4095), "&#128512;"}},
		{"surrogates", x(4095) + "😀", []string{x(4095), "😀"}},
		{"tags", `<pre><a href="u">` + x(5000) + "</a></pre>",
			[]string{`<pre><a href="u">` + x(4096) + "</a></pre>", `<pre><a href="u">` + x(904) + "</a></pre>"}},
		{"no empty pair", x(4096) + "<b>y</b>", []string{x(4096), "<b>y</b>"}},
		{"closing stays", "<b>" + x(4096) + "</b>y", []string{"<b>" + x(4096) + "</b>", "y"}},
	}
	for _, test := range tests {
		if got := Split(test.in); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: %d parts %.80q", test.name, len(got), got)
		}
	}
}

func FuzzSplit(f *testing.F) {
	f.Add("<b>bold &amp; more</b>\n\n", 500)
	f.Add(`<a href="x>`, 900)
	f.Add("&#x1F600;</i><pre>\xff ", 700)
	f.Fuzz(func(t *testing.T, piece string, times int) {
		checkSplit(t, strings.Repeat(piece, min(max(times, 1), 10000/(len(piece)+1)+1)))
	})
}
