package model

import (
	"strings"
	"testing"
)

func TestCleanName(t *testing.T) {
	long := strings.Repeat("ў", 200)
	cases := []struct{ name, in, want string }{
		{"ordinary", "nginx: worker", "nginx: worker"},
		{"terminal escape", "a\x1b[31mb\r\nc", "a[31mbc"},
		{"direction override", "a\u202eb\u200bc", "abc"},
		{"invalid UTF-8", "a\xffb", "a?b"},
		{"exactly the limit", long[:80*2], long[:80*2]},
		{"too long", long, long[:79*2] + "…"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CleanName(c.in); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
