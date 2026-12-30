package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The stylesheet is part of the contract, not a decoration: a page that loads it
// and a page that does not look like two different products, and the failure is
// silent. These tests make the wiring a specification.

func TestStylesheetIsServed(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Fatalf("content-type = %q, want text/css", ct)
	}
	body := rec.Body.String()

	// The variables are what every class depends on; a stylesheet without them
	// renders a page with no colours at all.
	for _, want := range []string{"--background:", "--primary:", "--destructive:", ".btn", ".field__input", ".card"} {
		if !strings.Contains(body, want) {
			t.Errorf("stylesheet is missing %q", want)
		}
	}
	// Tailwind-only at-rules must never reach the browser: they are compiler
	// syntax and would be dropped silently, leaving a page with no utilities.
	for _, unwanted := range []string{"@theme", "@custom-variant"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("stylesheet still carries the compiler-only directive %q", unwanted)
		}
	}
	// One cached file, one hop: this page is often the first request a new user
	// makes, sometimes before their mail works.
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("cache-control = %q, want immutable", cc)
	}
}

func TestTemplatesLoadTheStylesheet(t *testing.T) {
	for name, tmpl := range map[string]string{
		"enroll": enrollTmpl.Tree.Root.String(),
		"apppw":  appPwTmpl.Tree.Root.String(),
	} {
		if !strings.Contains(tmpl, "/static/app.css") {
			t.Errorf("%s template does not load /static/app.css", name)
		}
	}
}

func TestTemplatesCarryNoColourLiterals(t *testing.T) {
	// Colour belongs to the token file. A template that hard-codes one is how the
	// park ended up with three palettes; the CI gate greps the source, this test
	// catches it at unit-test speed.
	for name, tmpl := range map[string]string{
		"enroll": enrollTmpl.Tree.Root.String(),
		"apppw":  appPwTmpl.Tree.Root.String(),
	} {
		// The test has to name the syntax it forbids; the marker says so.
		for _, banned := range []string{"#", "rgb(", "background:", "color:"} { // design-gate: allow
			if strings.Contains(tmpl, banned) {
				t.Errorf("%s template contains %q — use a class from app.css", name, banned)
			}
		}
	}
}
