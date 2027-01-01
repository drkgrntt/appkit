// Package theme carries the light or dark choice made on an app's Settings
// page: a cookie, read by Middleware and set by Handler.
package theme

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v2"
)

const (
	// Cookie holds the choice. Without it the device's setting applies.
	Cookie = "theme"
	// Path is where the picker posts. Route Handler there.
	Path = "/settings/theme"
)

type key struct{}

// Parse returns "light", "dark", or "" for anything else.
func Parse(v string) string {
	if v == "light" || v == "dark" {
		return v
	}
	return ""
}

// With adds the choice to ctx for the views.
func With(ctx context.Context, v string) context.Context {
	return context.WithValue(ctx, key{}, Parse(v))
}

// From is the choice in ctx, or "".
func From(ctx context.Context) string {
	v, _ := ctx.Value(key{}).(string)
	return v
}

// Middleware passes the theme cookie to the views, signed in or not.
func Middleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		if v := Parse(c.Cookies(Cookie)); v != "" {
			c.SetUserContext(With(c.UserContext(), v))
		}
		return c.Next()
	}
}

// Handler saves the picker's choice and goes back to /settings. The choice only
// changes how pages look for this browser, so it lives in a cookie and needs no
// role. secure marks the cookie HTTPS only.
func Handler(secure bool, now func() time.Time) fiber.Handler {
	return func(c *fiber.Ctx) error {
		value := Parse(c.FormValue("theme"))
		cookie := &fiber.Cookie{Name: Cookie, Value: value, Path: "/", HTTPOnly: true, Secure: secure,
			SameSite: fiber.CookieSameSiteLaxMode, Expires: now().AddDate(1, 0, 0)}
		if value == "" { // System: forget the choice
			cookie.Expires = time.Unix(0, 0)
		}
		c.Cookie(cookie)
		return c.Redirect("/settings", fiber.StatusSeeOther)
	}
}
