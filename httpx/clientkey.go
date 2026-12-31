// Package httpx is the HTTP plumbing shared by the apps: rate limiting,
// security headers, the same-origin check and the access-form URL check.
package httpx

import (
	"net/netip"
	"strings"

	"github.com/gofiber/fiber/v2"
)

// ClientKey identifies the visitor for rate limiting. Production traffic arrives
// through the Cloudflare tunnel, which sets CF-Connecting-IP and overwrites any
// value the visitor sent; the server only listens on loopback, so nothing else
// can reach it. X-Real-IP (set by nginx) is the fallback for local runs and
// for any host still behind nginx. The socket address alone would always be the
// proxy's.
func ClientKey(c *fiber.Ctx) string {
	ip := ""
	if a, err := netip.ParseAddr(strings.TrimSpace(c.Get("CF-Connecting-IP"))); err == nil {
		ip = a.String()
	}
	if ip == "" {
		ip = strings.TrimSpace(c.Get("X-Real-IP"))
	}
	if ip == "" {
		ip = c.IP()
	}
	// One IPv6 customer holds a whole /64, so count the block, not the address.
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() {
		if block, err := a.WithZone("").Prefix(64); err == nil {
			return block.String()
		}
	}
	return ip
}
