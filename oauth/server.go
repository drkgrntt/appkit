package oauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"strings"
	"time"
	"unicode"

	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/account"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/mail"
	"github.com/drkgrntt/appkit/mcpauth"
	"github.com/drkgrntt/appkit/session"
)

// The routes. MCPPath is not mounted here: it is the resource the tokens are
// for, and the app serves it with mcpauth. With orgs, each org's own address
// (mcpauth.OrgPath) is a resource too.
const (
	MCPPath       = mcpauth.Path
	AuthorizePath = "/oauth/authorize"
	TokenPath     = "/oauth/token"
	RegisterPath  = "/oauth/register"
	ResourcePath  = "/.well-known/oauth-protected-resource"
	ServerPath    = "/.well-known/oauth-authorization-server"
	// RevokePath starts POST RevokePath/:id/revoke, the Disconnect button.
	RevokePath = "/settings/connected-apps"
)

// Public reports whether path is reachable signed out, for the app's auth
// middleware. It includes metadata addresses a client may try that don't exist,
// so they answer 404 and not the log in page.
func Public(path string) bool {
	switch path {
	case AuthorizePath, TokenPath, RegisterPath, ResourcePath, ResourcePath + MCPPath, ServerPath,
		ServerPath + MCPPath, "/.well-known/openid-configuration", "/.well-known/openid-configuration" + MCPPath:
		return true
	}
	// The same, for an org's own address.
	for _, prefix := range []string{ResourcePath, ServerPath, "/.well-known/openid-configuration"} {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			if _, ok := mcpauth.ParseOrgPath(rest); ok {
				return true
			}
		}
	}
	return false
}

// CookieFree reports whether path takes writes from another origin: the two
// endpoints a client's server calls, which read no cookie. Pass it to
// httpx.SameOrigin, along with mcpauth.IsPath.
func CookieFree(path string) bool { return path == TokenPath || path == RegisterPath }

// MetadataURL is what mcpauth.Config.ResourceMetadata should be.
func MetadataURL(baseURL string) string {
	return strings.TrimRight(baseURL, "/") + ResourcePath + MCPPath
}

// Config wires the server into an app.
type Config struct {
	DB      *sql.DB
	Now     func() time.Time // nil means time.Now
	BaseURL string           // the app's public URL
	App     string           // the app's name, as people see it
	Store   Store

	Mail  mail.Sender    // nil or mail off sends nothing
	Tasks *account.Tasks // runs the sends after the response
	// SecureCookies marks the cookie that holds a request over log in.
	SecureCookies bool

	// SignedIn returns the user of a request on a public page, or uuid.Nil. It
	// must look the session up with q and nothing else: consent asks again from
	// inside a transaction, where another connection could deadlock the pool.
	SignedIn func(c *fiber.Ctx, q session.Querier) (uuid.UUID, error)
	// Logout ends this browser's session and clears its cookie.
	Logout func(c *fiber.Ctx) error
	// UserID and OrgID are those of a signed-in request, for the Settings
	// section and its button. OrgID is not needed with no orgs.
	UserID func(c *fiber.Ctx) uuid.UUID
	OrgID  func(c *fiber.Ctx) uuid.UUID
	// Zone is the time zone dates show in. Nil means UTC.
	Zone func(c *fiber.Ctx) *time.Location
	// Page renders body in the app's shell, signed out or in.
	Page func(c *fiber.Ctx, title string, body templ.Component) error
	// SecondFactor, if set, makes a user who has one give a fresh code to allow
	// a connection. A *twofactor.Store is one. Nil asks for nothing.
	SecondFactor SecondFactor
}

// SecondFactor is what consent needs of package twofactor. Check returns the
// errors that package does.
type SecondFactor interface {
	Enabled(ctx context.Context, userID uuid.UUID) (bool, error)
	Check(ctx context.Context, userID uuid.UUID, code string) error
}

// codeField is the consent form's field for a second factor's code.
const codeField = "two_factor_code"

// Server is a mounted Config.
type Server struct {
	cfg    Config
	base   string
	failed *httpx.FailureLimiter
}

// Mount adds the routes.
func Mount(app fiber.Router, cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Server{cfg: cfg, base: strings.TrimRight(cfg.BaseURL, "/"),
		// Only failed exchanges count, and the cap is high: everyone using
		// one of these clients reaches the app from its few addresses.
		failed: httpx.NewFailureLimiter(100, 5*time.Minute, cfg.Now)}
	app.Get(ResourcePath, s.resourceMetadata)
	app.Get(ResourcePath+MCPPath, s.resourceMetadata)
	if cfg.Store.o.Orgs {
		app.Get(ResourcePath+mcpauth.OrgRoute, s.orgResourceMetadata)
	}
	app.Get(ServerPath, s.serverMetadata)
	app.Post(RegisterPath, httpx.RateLimit(registrationsPerHour, time.Hour, cfg.Now), s.register)
	app.Get(AuthorizePath, s.authorizePage)
	app.Post(AuthorizePath, s.decide)
	app.Post(TokenPath, s.token)
	app.Post(RevokePath+"/:id/revoke", s.disconnect)
	return s
}

func (s *Server) resource() string { return s.base + MCPPath }

func (s *Server) orgResource(org uuid.UUID) string { return s.base + mcpauth.OrgPath(org) }

// resourceOrg reads a request's resource: the endpoint itself, with a nil org,
// or one org's own address.
func (s *Server) resourceOrg(resource string) (uuid.UUID, bool) {
	if resource == s.resource() {
		return uuid.Nil, true
	}
	path, ok := strings.CutPrefix(resource, s.base)
	if !ok || !s.cfg.Store.o.Orgs {
		return uuid.Nil, false
	}
	return mcpauth.ParseOrgPath(path)
}

func (s *Server) resourceMetadata(c *fiber.Ctx) error {
	return s.describe(c, s.resource())
}

// orgResourceMetadata looks nothing up, so it says nothing about whether the
// org exists.
func (s *Server) orgResourceMetadata(c *fiber.Ctx) error {
	path, _ := strings.CutPrefix(c.Path(), ResourcePath)
	org, ok := mcpauth.ParseOrgPath(path)
	if !ok {
		return fiber.ErrNotFound
	}
	return s.describe(c, s.orgResource(org))
}

func (s *Server) describe(c *fiber.Ctx, resource string) error {
	return c.JSON(fiber.Map{
		"resource":                 resource,
		"authorization_servers":    []string{s.base},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            s.cfg.App,
	})
}

// client_id_metadata_document_supported is left out on purpose: clients use
// registration instead.
func (s *Server) serverMetadata(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"issuer":                                         s.base,
		"authorization_endpoint":                         s.base + AuthorizePath,
		"token_endpoint":                                 s.base + TokenPath,
		"registration_endpoint":                          s.base + RegisterPath,
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"authorization_response_iss_parameter_supported": true,
	})
}

const (
	registrationsPerHour = 30
	maxRegistration      = 4 << 10
	maxForm              = 8 << 10 // of a token or consent post
	maxRedirects         = 10
	maxClientName        = 100
	// A client that nobody allowed is dropped after this long.
	unusedClientLifetime = 7 * 24 * time.Hour
	// MaxUnusedClients is the most clients kept that nobody has allowed. Past it
	// the oldest is dropped, so a flood of registrations cannot fill the table or
	// stop a new one.
	MaxUnusedClients = 500
)

// oauthError is the JSON the token and registration endpoints refuse with.
func oauthError(c *fiber.Ctx, status int, code, description string) error {
	return c.Status(status).JSON(fiber.Map{"error": code, "error_description": description})
}

func mediaType(c *fiber.Ctx) string {
	t, _, _ := mime.ParseMediaType(c.Get(fiber.HeaderContentType))
	return t
}

func (s *Server) register(c *fiber.Ctx) error {
	var in struct {
		ClientName    string   `json:"client_name"`
		RedirectURIs  []string `json:"redirect_uris"`
		AuthMethod    string   `json:"token_endpoint_auth_method"`
		GrantTypes    []string `json:"grant_types"`
		ResponseTypes []string `json:"response_types"`
	}
	refuse := func(code, description string) error {
		return oauthError(c, fiber.StatusBadRequest, code, description)
	}
	if mediaType(c) != fiber.MIMEApplicationJSON || len(c.BodyRaw()) > maxRegistration || json.Unmarshal(c.BodyRaw(), &in) != nil {
		return refuse("invalid_client_metadata", "Send JSON of at most 4 KB.")
	}
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > maxRedirects {
		return refuse("invalid_redirect_uri", "Send between 1 and 10 redirect_uris.")
	}
	for _, uri := range in.RedirectURIs {
		if !allowedRedirect(uri) {
			return refuse("invalid_redirect_uri", "That redirect address is not allowed here.")
		}
	}
	if in.AuthMethod != "" && in.AuthMethod != "none" {
		return refuse("invalid_client_metadata", "Only public clients (token_endpoint_auth_method none) are supported.")
	}
	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return refuse("invalid_client_metadata", "Only authorization_code and refresh_token are supported.")
		}
	}
	for _, r := range in.ResponseTypes {
		if r != "code" {
			return refuse("invalid_client_metadata", "Only the code response type is supported.")
		}
	}

	uris, err := json.Marshal(in.RedirectURIs)
	if err != nil {
		return err
	}
	name, now := cleanName(in.ClientName), s.cfg.Now()
	id, err := s.keepClient(c.UserContext(), name, string(uris), now)
	if err != nil {
		return err
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"client_id":                  id,
		"client_id_issued_at":        now.Unix(),
		"client_name":                name,
		"redirect_uris":              in.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

// keepClient returns the client with this name and these redirect addresses,
// making it if there is none, and keeps the unused ones few. Clients hold no
// secret, so two callers can share one.
func (s *Server) keepClient(ctx context.Context, name, uris string, now time.Time) (uuid.UUID, error) {
	fail := func(err error) (uuid.UUID, error) { return uuid.Nil, fmt.Errorf("register client: %w", err) }
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// One registration at a time, so the match and the cap hold.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('oauth_clients'))`); err != nil {
		return fail(err)
	}
	const unused = `NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = c.id)`
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_clients c WHERE c.created_at < $1 AND `+unused,
		now.Add(-unusedClientLifetime)); err != nil {
		return fail(err)
	}
	var id uuid.UUID
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM oauth_clients WHERE name = $1 AND redirect_uris = $2::jsonb ORDER BY created_at LIMIT 1`,
		name, uris).Scan(&id)
	switch {
	case err == nil:
		// Registered again, so it is about to be used.
		if _, err := tx.ExecContext(ctx, `UPDATE oauth_clients SET created_at = $2 WHERE id = $1`, id, now); err != nil {
			return fail(err)
		}
	case errors.Is(err, sql.ErrNoRows):
		// Make room: the newest stay, as they may be waiting to be allowed.
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_clients WHERE id IN (
			SELECT c.id FROM oauth_clients c WHERE `+unused+` ORDER BY c.created_at DESC, c.id OFFSET $1)`,
			MaxUnusedClients-1); err != nil {
			return fail(err)
		}
		id = uuid.New()
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO oauth_clients (id, name, redirect_uris, created_at) VALUES ($1, $2, $3, $4)`,
			id, name, uris, now); err != nil {
			return fail(err)
		}
	default:
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	return id, nil
}

// cleanName makes a client's chosen name safe to show on one line: no control
// or direction-changing characters, and not too long. It is still whatever the
// client said, so pages show the redirect host beside it.
func cleanName(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	if r := []rune(name); len(r) > maxClientName {
		name = string(r[:maxClientName])
	}
	if name == "" {
		return "Unnamed app"
	}
	return name
}

type client struct {
	id        uuid.UUID
	name      string
	redirects []string
}

var errNoClient = errors.New("no such client")

func (s *Server) client(ctx context.Context, id string) (client, error) {
	var cl client
	var uris []byte
	parsed, err := uuid.Parse(id)
	if err != nil {
		return cl, errNoClient
	}
	err = s.cfg.DB.QueryRowContext(ctx, `SELECT id, name, redirect_uris FROM oauth_clients WHERE id = $1`, parsed).
		Scan(&cl.id, &cl.name, &uris)
	if errors.Is(err, sql.ErrNoRows) {
		return cl, errNoClient
	}
	if err != nil {
		return cl, fmt.Errorf("find client: %w", err)
	}
	return cl, json.Unmarshal(uris, &cl.redirects)
}
