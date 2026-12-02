package web

import (
	"embed"
	"io/fs"
)

//go:embed public/*
var embeddedAssets embed.FS

// DistFS returns the embedded PWA asset filesystem rooted at web/public.
func DistFS() (fs.FS, error) {
	return fs.Sub(embeddedAssets, "public")
}
