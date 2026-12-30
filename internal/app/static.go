package app

// The stylesheet is the park's design system, copied from the Design repository
// and pinned in DESIGN_PIN.
//
// Why a copy and not a CDN link: this page is the first thing a new user sees,
// on a phone, often before their mail works. A third-party request would put a
// network round trip in front of the first paint for no benefit, and a DNS or
// CDN hiccup would render the form unstyled. `go:embed` ships it inside the
// binary, so the response is one file and one hop.
//
// The file is generated from `tokens/tokens.css` + `primitives.css` by
// `scripts/build-css.mjs` in Design; the Tailwind-only at-rules are already
// stripped there.

import (
	_ "embed"
	"net/http"
	"time"
)

//go:embed static/app.css
var stylesheet []byte

// handleStylesheet serves the embedded CSS. It is immutable for the lifetime of
// the binary, so the browser is told to keep it: a returning user gets the form
// styled without any request at all.
func (s *Server) handleStylesheet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "app.css", time.Time{}, bytesReader(stylesheet))
}
