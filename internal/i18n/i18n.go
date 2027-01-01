// Package i18n gives user-facing texts in the chosen language.
// Every parameter is HTML-escaped, because file and package names are hostile
// input and the texts are sent to Telegram as HTML.
package i18n

import (
	"fmt"
	"html"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Yescrypt/serverqalqon/locales"
)

// English is used when the chosen language has no text.
const fallback = "en"

// Translator holds the loaded texts: language -> "section.name" -> text.
type Translator struct {
	texts map[string]map[string]string
}

// Load reads the translation files built into the program.
func Load() (*Translator, error) {
	return load(locales.FS)
}

func load(files fs.FS) (*Translator, error) {
	t := &Translator{texts: map[string]map[string]string{}}
	for _, lang := range []string{"uz", "en"} {
		texts, err := readFile(files, lang+".toml")
		if err != nil {
			return nil, err
		}
		t.texts[lang] = texts
	}
	return t, nil
}

func readFile(files fs.FS, name string) (map[string]string, error) {
	var sections map[string]map[string]string
	if _, err := toml.DecodeFS(files, name, &sections); err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	texts := map[string]string{}
	for section, entries := range sections {
		for key, text := range entries {
			texts[section+"."+key] = text
		}
	}
	return texts, nil
}

// T returns the text for key with {name} placeholders filled from params.
// A missing text never stops the program: English is used, then the key itself.
func (t *Translator) T(lang, key string, params map[string]string) string {
	text, ok := t.texts[lang][key]
	if !ok {
		slog.Warn("translation missing", "lang", lang, "key", key)
		text, ok = t.texts[fallback][key]
	}
	if !ok {
		return key
	}
	return fill(text, params)
}

// fill replaces all placeholders in one pass, so a value that itself looks
// like a placeholder is not expanded again.
func fill(text string, params map[string]string) string {
	var pairs []string
	for name, value := range params {
		pairs = append(pairs, "{"+name+"}", html.EscapeString(value))
	}
	return strings.NewReplacer(pairs...).Replace(text)
}
