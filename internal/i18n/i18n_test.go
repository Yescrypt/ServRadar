package i18n

import (
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Yescrypt/serverqalqon/locales"
)

var placeholder = regexp.MustCompile(`\{[^{}]*\}`)

func placeholders(text string) []string {
	found := placeholder.FindAllString(text, -1)
	slices.Sort(found)
	return slices.Compact(found)
}

func TestFilesMatch(t *testing.T) {
	tr, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	en, uz := tr.texts["en"], tr.texts["uz"]
	for key := range maps.Keys(en) {
		if _, ok := uz[key]; !ok {
			t.Errorf("uz.toml has no key %q", key)
		} else if !slices.Equal(placeholders(en[key]), placeholders(uz[key])) {
			t.Errorf("key %q: placeholders en=%v uz=%v", key, placeholders(en[key]), placeholders(uz[key]))
		}
	}
	for key := range maps.Keys(uz) {
		if _, ok := en[key]; !ok {
			t.Errorf("en.toml has no key %q", key)
		}
	}
}

func TestUzbekApostrophe(t *testing.T) {
	data, err := fs.ReadFile(locales.FS, "uz.toml")
	if err != nil {
		t.Fatal(err)
	}
	for number, line := range strings.Split(string(data), "\n") {
		if strings.ContainsAny(line, "‘’ʻʼ`") {
			t.Errorf("uz.toml line %d: use the ASCII apostrophe: %s", number+1, line)
		}
	}
}

func TestT(t *testing.T) {
	files := fstest.MapFS{
		"en.toml": {Data: []byte("[a]\nhello = \"Hi {name} {version}\"\nonly_en = \"English\"\n")},
		"uz.toml": {Data: []byte("[a]\nhello = \"Salom {name} {version}\"\n")},
	}
	tr, err := load(files)
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"name": "bob", "version": "1.0"}

	tests := []struct {
		name, lang, key string
		params          map[string]string
		want            string
	}{
		{"chosen language", "uz", "a.hello", params, "Salom bob 1.0"},
		{"escaped", "uz", "a.hello", map[string]string{"name": "<script>&", "version": "1"}, "Salom &lt;script&gt;&amp; 1"},
		{"no double expansion", "en", "a.hello", map[string]string{"name": "{version}", "version": "2"}, "Hi {version} 2"},
		{"fallback to English", "uz", "a.only_en", nil, "English"},
		{"unknown language", "de", "a.hello", params, "Hi bob 1.0"},
		{"missing key", "uz", "a.nothing", params, "a.nothing"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := tr.T(test.lang, test.key, test.params); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}
