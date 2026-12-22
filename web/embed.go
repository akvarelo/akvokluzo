// Package web holds the frontend, embedded into the binary.
package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html app.js settings.html settings.js nav.js kit.js kit.css page.css
var assets embed.FS

// FS returns the embedded frontend.
func FS() fs.FS { return assets }
