// Package mcpauth puts a bearer-token check in front of an MCP (or other)
// http.Handler on a Fiber app. It belongs outside any session or cookie
// middleware: every check the endpoint needs happens here.
package mcpauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/orgctx"
)

const (
	// After MaxFailures bad tokens in Window, a client's further bad tokens get
	// 429 until the window ends. A good token is always served.
	MaxFailures = 10
	Window      = 5 * time.Minute

	// timeout bounds one request's work.
	timeout = 45 * time.Second
)

// ErrExpired is for a token that was issued and no longer works, such as an
// expired OAuth access token. It wraps apikey.ErrNoToken, and is refused
// without counting toward a block: the client needs to refresh, and clients
// that share an address must not lock each other out.
var ErrExpired = fmt.Errorf("expired: %w", apikey.ErrNoToken)

// Scope adds what a token may act on to a request's context: whose data it
// reaches, who it acts as, whether it may write.
type Scope func(context.Context) context.Context

// Config is what New needs. All fields but ResourceMetadata are required.
type Config struct {
	// BaseURL is the app's own address. A request with another Origin is refused.
	BaseURL string
	Now     func() time.Time
	// Authenticate looks the token up. It returns apikey.ErrNoToken for one that
	// may not be used; any other error is the server's fault.
	Authenticate func(ctx context.Context, secret string, now time.Time) (Scope, error)
	// Handler serves authenticated requests. Its context holds only what Scope
	// put there, and is cancelled after 45 seconds.
	Handler http.Handler
	// ResourceMetadata is the address of the OAuth metadata for Path. A 401
	// then names it, so a client knows where to sign in. A per-org address
	// names its own, which is this followed by "/o/<org>". Empty for none.
	ResourceMetadata string
}

// New returns the handler. Each call has its own count of bad tokens, so mount
// one handler on all of an endpoint's verbs and addresses (see Mount).
//
// At a per-org address, the context Scope makes must be for that org, by
// orgctx, or the request is refused.
func New(cfg Config) fiber.Handler {
	if cfg.Now == nil || cfg.Authenticate == nil || cfg.Handler == nil {
		panic("mcpauth: incomplete config")
	}
	failures := httpx.NewFailureLimiter(MaxFailures, Window, cfg.Now)

	// invalid says a token was sent and refused.
	unauthorized := func(c *fiber.Ctx, org uuid.UUID, invalid bool) error {
		challenge := "Bearer"
		if cfg.ResourceMetadata != "" {
			metadata := cfg.ResourceMetadata
			if org != uuid.Nil {
				metadata += strings.TrimPrefix(OrgPath(org), Path)
			}
			challenge += ` resource_metadata="` + metadata + `"`
			if invalid {
				challenge += `, error="invalid_token"`
			}
		}
		c.Set(fiber.HeaderWWWAuthenticate, challenge)
		return c.Status(fiber.StatusUnauthorized).SendString("A valid API token is required.")
	}
	return func(c *fiber.Ctx) error {
		if from := c.Get(fiber.HeaderOrigin); from != "" && !httpx.OriginMatches(cfg.BaseURL, from) {
			return fiber.NewError(fiber.StatusForbidden, "Cross-origin request refused.")
		}
		// The org this address is for, or nil at Path. The route is checked as
		// well as the path, so a loosely matched spelling can't skip this.
		var only uuid.UUID
		if c.Route().Path == OrgRoute || strings.HasPrefix(c.Path(), orgPrefix) {
			org, ok := ParseOrgPath(c.Path())
			if !ok {
				return fiber.ErrNotFound
			}
			only = org
		}
		scheme, secret, _ := strings.Cut(c.Get(fiber.HeaderAuthorization), " ")
		if secret = strings.TrimSpace(secret); !strings.EqualFold(scheme, "Bearer") || secret == "" {
			return unauthorized(c, only, false)
		}
		scope, err := cfg.Authenticate(c.UserContext(), secret, cfg.Now())
		if errors.Is(err, apikey.ErrNoToken) {
			// The block is only for bad tokens: clients share addresses, so a
			// good one is looked up and served whatever others have sent.
			if !errors.Is(err, ErrExpired) {
				if failures.Blocked(c) {
					return fiber.NewError(fiber.StatusTooManyRequests, "Too many bad tokens. Wait a few minutes.")
				}
				failures.Fail(c)
			}
			return unauthorized(c, only, true)
		}
		if err != nil {
			return err
		}
		if scope == nil {
			return errors.New("mcpauth: token has no scope")
		}
		// The request's own context is fasthttp's, which is reused after the
		// response, so give the handler a plain one.
		scoped := scope(context.Background())
		if only != uuid.Nil {
			// A good token for another org is no guess, so it isn't counted.
			if org, err := orgctx.From(scoped); err != nil || org != only {
				return unauthorized(c, only, true)
			}
		}
		return adaptor.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(scoped, timeout)
			defer cancel()
			cfg.Handler.ServeHTTP(w, r.WithContext(ctx))
		}))(c)
	}
}
