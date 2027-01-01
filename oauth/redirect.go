package oauth

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// The only addresses a client can register, so a code can't be sent anywhere
// else. Claude's and ChatGPT's are theirs; the loopback form is for a client on
// the person's own computer, such as Claude Code.
var (
	fixedRedirects = map[string]bool{
		"https://claude.ai/api/mcp/auth_callback":               true,
		"https://chatgpt.com/connector_platform_oauth_redirect": true,
	}
	chatgptRedirect  = regexp.MustCompile(`^https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}$`)
	loopbackRedirect = regexp.MustCompile(`^(http://(?:localhost|127\.0\.0\.1))(?::([0-9]{1,5}))?((?:/[A-Za-z0-9._~-]*)*)$`)
)

// splitLoopback returns a loopback address without its port.
func splitLoopback(uri string) (string, bool) {
	m := loopbackRedirect.FindStringSubmatch(uri)
	if m == nil || len(uri) > 300 {
		return "", false
	}
	if m[2] != "" {
		if port, err := strconv.Atoi(m[2]); err != nil || port < 1 || port > 65535 {
			return "", false
		}
	}
	for _, segment := range strings.Split(m[3], "/") {
		if segment == "." || segment == ".." {
			return "", false
		}
	}
	return m[1] + m[3], true
}

func allowedRedirect(uri string) bool {
	if fixedRedirects[uri] || chatgptRedirect.MatchString(uri) {
		return true
	}
	_, ok := splitLoopback(uri)
	return ok
}

// matchesRedirect compares a request's address with a registered one: exactly,
// except that a loopback client picks its port each time.
func matchesRedirect(registered []string, uri string) bool {
	if !allowedRedirect(uri) {
		return false
	}
	bare, loopback := splitLoopback(uri)
	for _, r := range registered {
		if r == uri {
			return true
		}
		if other, ok := splitLoopback(r); loopback && ok && other == bare {
			return true
		}
	}
	return false
}

// originAndHost are of an allowed redirect address.
func originAndHost(uri string) (origin, host string) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", ""
	}
	return u.Scheme + "://" + u.Host, u.Host
}
