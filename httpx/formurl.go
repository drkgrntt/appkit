package httpx

import (
	"net/url"
	"strings"
)

// ValidFormURL reports whether raw is an absolute https URL whose host is safe
// to put in a Content-Security-Policy.
func ValidFormURL(raw string) bool {
	u, err := url.Parse(raw)
	// A quote, comma or semicolon in the host would add a directive to the CSP.
	return err == nil && u.Scheme == "https" && u.Host != "" && !strings.ContainsAny(u.Host, "'\";,")
}

// FormOrigin is the scheme and host of a form URL, with the host as written.
// Use Origin for a normalized one.
func FormOrigin(formURL string) string {
	u, err := url.Parse(formURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
