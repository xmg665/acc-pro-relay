package web

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var rawStatic embed.FS

func StaticFS() (fs.FS, error) {
	return fs.Sub(rawStatic, "static")
}
