package session

import (
	"time"

	"github.com/gofiber/fiber/v2"
)

func cookie(name, value string, secure bool, expires time.Time, maxAge int) *fiber.Cookie {
	return &fiber.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HTTPOnly: true,
		SameSite: fiber.CookieSameSiteLaxMode,
		Secure:   secure,
		Expires:  expires,
		MaxAge:   maxAge,
	}
}

// SetCookie sends the token to the browser in a cookie called name.
func SetCookie(c *fiber.Ctx, name, token string, secure bool) {
	c.Cookie(cookie(name, token, secure, time.Now().Add(Lifetime), int(Lifetime.Seconds())))
}

// ClearCookie expires the cookie.
func ClearCookie(c *fiber.Ctx, name string, secure bool) {
	c.Cookie(cookie(name, "", secure, time.Unix(0, 0), -1))
}

// SignedOut answers a request with no live session. It redirects page loads to
// /login. htmx requests and writes get a 401, because a followed redirect ends
// on a 200 login page and looks like success.
func SignedOut(c *fiber.Ctx) error {
	htmx := c.Get("HX-Request") == "true"
	if !htmx && (c.Method() == fiber.MethodGet || c.Method() == fiber.MethodHead) {
		return c.Redirect("/login", fiber.StatusSeeOther)
	}
	if htmx {
		c.Set("HX-Redirect", "/login")
	}
	return c.Status(fiber.StatusUnauthorized).SendString("Your session has ended. Log in again.")
}
