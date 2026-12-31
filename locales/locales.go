// Package locales holds every text that users see, one TOML file per language.
// The files are built into the program, so the server needs no extra files.
package locales

import "embed"

// FS contains uz.toml and en.toml.
//
//go:embed uz.toml en.toml
var FS embed.FS
