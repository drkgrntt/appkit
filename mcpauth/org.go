package mcpauth

import (
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// An app with orgs serves its endpoint at Path, where a credential reaches its
// own org, and at an address per org, so one client can hold a connector for
// each. An org's address only narrows: it takes that org's credentials and no
// others.
const (
	Path      = "/mcp"
	orgPrefix = Path + "/o/"
	// OrgRoute is the route pattern of the per-org addresses.
	OrgRoute = orgPrefix + ":org"
)

// OrgPath is the path of org's own address.
func OrgPath(org uuid.UUID) string { return orgPrefix + org.String() }

// ParseOrgPath returns the org of a per-org address. Only the spelling OrgPath
// gives is one, and never the nil org.
func ParseOrgPath(path string) (uuid.UUID, bool) {
	raw, ok := strings.CutPrefix(path, orgPrefix)
	if !ok {
		return uuid.Nil, false
	}
	org, err := uuid.Parse(raw)
	if err != nil || org == uuid.Nil || org.String() != raw {
		return uuid.Nil, false
	}
	return org, true
}

// IsPath reports whether path is an address of the endpoint, for the app's
// session and same-origin checks to leave to New's handler.
func IsPath(path string) bool {
	_, org := ParseOrgPath(path)
	return path == Path || org
}

// Mount puts the handler from New on every verb of Path and of OrgRoute, so
// both share its checks and its count of bad tokens.
func Mount(app fiber.Router, serve fiber.Handler) {
	for _, path := range []string{Path, OrgRoute} {
		app.Get(path, serve)
		app.Post(path, serve)
		app.Delete(path, serve)
	}
}
