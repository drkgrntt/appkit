package httpx

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v2"
)

// SameOrigin rejects writes that don't come from the app's own pages. It reads
// Origin, falling back to Referer; a request with neither is rejected.
//
// exempt names the paths that skip the check. Exempt only a path whose
// credential is not a cookie: a bearer token, or a secret in the path. A nil
// exempt checks every path.
func SameOrigin(baseURL string, exempt func(path string) bool) (fiber.Handler, error) {
	want := Origin(baseURL)
	if want == "" {
		return nil, fmt.Errorf("APP_BASE_URL %q must be a URL such as https://books.example.com", baseURL)
	}
	return func(c *fiber.Ctx) error {
		if exempt != nil && exempt(c.Path()) {
			return c.Next()
		}
		switch c.Method() {
		case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions, fiber.MethodTrace:
			return c.Next()
		}
		from := c.Get(fiber.HeaderOrigin)
		if from == "" {
			from = c.Get(fiber.HeaderReferer)
		}
		if Origin(from) != want {
			return fiber.NewError(fiber.StatusForbidden, "Cross-origin request refused.")
		}
		return c.Next()
	}, nil
}

// OriginMatches reports whether a request's Origin header is the app's own.
func OriginMatches(baseURL, header string) bool {
	return Origin(header) != "" && Origin(header) == Origin(baseURL)
}

// Origin is "scheme://host" in lower case with default ports dropped, or "" if
// raw is not an http or https URL.
func Origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	switch scheme {
	case "http":
		host = strings.TrimSuffix(host, ":80")
	case "https":
		host = strings.TrimSuffix(host, ":443")
	default:
		return ""
	}
	return scheme + "://" + host
}
