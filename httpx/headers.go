package httpx

import (
	"strings"

	"github.com/gofiber/fiber/v2"
)

// CSP allows only this site's files: no inline scripts or styles.
const CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"

// HeaderConfig is what differs between apps in SecurityHeaders.
type HeaderConfig struct {
	// HSTS needs HTTPS, so leave it off locally.
	HSTS bool
	// ServiceWorker is the path of the app's service worker script, such as
	// "/static/sw.js". "" for an app without one.
	ServiceWorker string
}

// SecurityHeaders sets the response headers. Everything outside /static/ is
// marked no-store.
func SecurityHeaders(cfg HeaderConfig) fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Referrer-Policy", "same-origin")
		c.Set("Content-Security-Policy", CSP)
		if cfg.HSTS {
			c.Set("Strict-Transport-Security", "max-age=31536000")
		}
		// Private data should not stay in browser or proxy caches.
		if !strings.HasPrefix(c.Path(), "/static/") {
			c.Set("Cache-Control", "no-store")
		}
		if cfg.ServiceWorker != "" && c.Path() == cfg.ServiceWorker {
			// Lets the worker cover the whole site, and stops a proxy serving an
			// old one after a deploy.
			c.Set("Service-Worker-Allowed", "/")
			c.Set("Cache-Control", "no-cache")
		}
		return c.Next()
	}
}

// FormActionCSP is CSP with one more origin allowed for form posts. origin goes
// into the policy as given, so it must come from a URL that ValidFormURL
// accepted.
func FormActionCSP(origin string) string {
	return strings.Replace(CSP, "form-action 'self';", "form-action 'self' "+origin+";", 1)
}

// AllowFormAction lets the current page post a form to origin as well as this
// site. Nothing else in the policy changes.
func AllowFormAction(c *fiber.Ctx, origin string) {
	c.Set("Content-Security-Policy", FormActionCSP(origin))
}

// AllowTurnstile lets the current page load Cloudflare's human check. Call it
// after the page's policy is set.
func AllowTurnstile(c *fiber.Ctx) {
	const origin = "https://challenges.cloudflare.com"
	policy := string(c.Response().Header.Peek("Content-Security-Policy"))
	c.Set("Content-Security-Policy", strings.Replace(policy, "default-src 'self';",
		"default-src 'self'; script-src 'self' "+origin+"; frame-src "+origin+";", 1))
}
