// Package web holds the frontend, embedded into the binary.
package web

import (
	"embed"
	"io/fs"

	"github.com/akvarelo/webkit"
)

//go:embed index.html app.js log.html log.js conns.js settings.html settings.js nav.js page.css
var assets embed.FS

// FS returns the embedded frontend with the shared kit.css and kit.js.
func FS() fs.FS { return webkit.With(assets) }
