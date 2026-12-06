package goxis

import (
	_ "embed"
	"strings"
)

const DocsPath = "/docs"

//go:embed docs/index.html
var docsHTML string

//go:embed docs/explorer.js
var docsJS string

//go:embed docs/style.css
var docsCSS string

func documentationPath(path string) bool {
	return path == OpenAPIPath || path == DocsPath || strings.HasPrefix(path, DocsPath+"/")
}

func serveDocs(ctx *Context, path string) error {
	var content, media string
	switch path {
	case DocsPath:
		content, media = docsHTML, "text/html; charset=utf-8"
	case DocsPath + "/explorer.js":
		content, media = docsJS, "text/javascript; charset=utf-8"
	case DocsPath + "/style.css":
		content, media = docsCSS, "text/css; charset=utf-8"
	default:
		writeError(ctx.Writer, 404)
		return nil
	}
	ctx.Writer.Header().Set("Content-Type", media)
	ctx.Writer.Header().Set("X-Content-Type-Options", "nosniff")
	ctx.Writer.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	_, err := ctx.Writer.Write([]byte(content))
	return err
}
