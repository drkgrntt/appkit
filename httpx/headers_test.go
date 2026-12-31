package httpx

import (
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestSecurityHeaders(t *testing.T) {
	ok := func(c *fiber.Ctx) error { return nil }
	app := fiber.New()
	app.Use(SecurityHeaders(HeaderConfig{HSTS: true, ServiceWorker: "/static/sw.js"}))
	app.Get("/*", ok)

	for path, want := range map[string]map[string]string{
		"/": {
			"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
			"Content-Security-Policy": CSP, "Strict-Transport-Security": "max-age=31536000",
			"Cache-Control": "no-store", "Service-Worker-Allowed": "",
		},
		"/static/css/base.css": {"Cache-Control": "", "Service-Worker-Allowed": ""},
		"/static/sw.js":        {"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"},
	} {
		res := send(t, app, "GET", path, "")
		for name, value := range want {
			if got := res.Header.Get(name); got != value {
				t.Errorf("%s %s: got %q, want %q", path, name, got, value)
			}
		}
	}
}

func TestSecurityHeadersWithoutHSTSOrServiceWorker(t *testing.T) {
	app := fiber.New()
	app.Use(SecurityHeaders(HeaderConfig{}))
	app.Get("/*", func(c *fiber.Ctx) error { return nil })
	res := send(t, app, "GET", "/static/sw.js", "")
	for _, name := range []string{"Strict-Transport-Security", "Service-Worker-Allowed", "Cache-Control"} {
		if got := res.Header.Get(name); got != "" {
			t.Errorf("%s: got %q, want none", name, got)
		}
	}
}

func TestFormActionAndTurnstileWidenOnlyTheirDirectives(t *testing.T) {
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error {
		AllowFormAction(c, "https://forms.example.com")
		AllowTurnstile(c)
		return nil
	})
	const want = "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; " +
		"frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://forms.example.com; object-src 'none'"
	if got := send(t, app, "GET", "/", "").Header.Get("Content-Security-Policy"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
