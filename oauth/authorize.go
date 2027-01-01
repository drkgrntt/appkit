package oauth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/orgctx"
	"github.com/drkgrntt/appkit/twofactor"
)

const (
	// requestCookie holds an authorization request while the person logs in.
	requestCookie   = "oauth_request"
	requestLifetime = 10 * time.Minute
	// maxRequest is the longest authorization request, so it fits a cookie.
	maxRequest = 2048
)

// The parts of a request this server reads. The rest are dropped.
var requestKeys = []string{"response_type", "client_id", "redirect_uri", "code_challenge",
	"code_challenge_method", "state", "resource", "scope"}

var challengeShape = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// request is a checked authorization request. With Error set, the client and
// redirect address are good and the rest is not.
type request struct {
	client         client
	redirect       string
	challenge      string
	state          string
	values         url.Values
	oauthError     string
	errDescription string
	// org is set when the request is for one org's own address. The grant can
	// then be for that org only.
	org uuid.UUID
}

var errBadRequest = errors.New("bad authorization request")

// parse checks every part of a request, on both the page and the post. An error
// means the client or redirect address can't be trusted, so nothing may be sent
// there.
func (s *Server) parse(ctx context.Context, raw string) (request, error) {
	var r request
	in, err := url.ParseQuery(raw)
	if err != nil {
		return r, errBadRequest
	}
	r.values = url.Values{}
	for _, k := range requestKeys {
		if v, ok := in[k]; ok {
			r.values[k] = v
		}
	}
	if len(r.values.Encode()) > maxRequest || len(r.values["client_id"]) != 1 || len(r.values["redirect_uri"]) != 1 {
		return r, errBadRequest
	}
	r.client, err = s.client(ctx, r.values.Get("client_id"))
	if errors.Is(err, errNoClient) {
		return r, errBadRequest
	}
	if err != nil {
		return r, err
	}
	r.redirect = r.values.Get("redirect_uri")
	if !matchesRedirect(r.client.redirects, r.redirect) {
		return r, errBadRequest
	}
	r.state, r.challenge = r.values.Get("state"), r.values.Get("code_challenge")

	fail := func(code, description string) (request, error) {
		r.oauthError, r.errDescription = code, description
		return r, nil
	}
	for _, k := range requestKeys {
		if len(r.values[k]) > 1 {
			return fail("invalid_request", k+" was sent twice.")
		}
	}
	switch {
	case r.values.Get("response_type") != "code":
		return fail("unsupported_response_type", "Only response_type=code is supported.")
	case r.values.Get("code_challenge_method") != "S256" || !challengeShape.MatchString(r.challenge):
		return fail("invalid_request", "PKCE with S256 is required.")
	}
	if r.values.Has("resource") {
		org, ok := s.resourceOrg(r.values.Get("resource"))
		if !ok {
			return fail("invalid_target", "Unknown resource.")
		}
		r.org = org
	}
	return r, nil
}

// back redirects to the client with the answer, the state and the issuer.
func (s *Server) back(c *fiber.Ctx, r request, answer url.Values) error {
	u, err := url.Parse(r.redirect)
	if err != nil {
		return err
	}
	if r.values.Has("state") {
		answer.Set("state", r.state)
	}
	answer.Set("iss", s.base)
	u.RawQuery = answer.Encode()
	return c.Redirect(u.String(), fiber.StatusSeeOther)
}

func (s *Server) page(c *fiber.Ctx, status int, data consentData) error {
	c.Status(status)
	return s.cfg.Page(c, "Connect an app", consent(data))
}

func (s *Server) badRequest(c *fiber.Ctx) error {
	c.Status(fiber.StatusBadRequest)
	return s.cfg.Page(c, "Can't connect", refused(s.cfg.App))
}

// ownedOrg is the org of an address, as the only choice, or nothing if the user
// can't connect an app to it.
func (s *Server) ownedOrg(ctx context.Context, userID, orgID uuid.UUID) ([]orgctx.Choice, error) {
	ok, err := s.cfg.Store.allowed(ctx, s.cfg.DB, userID, orgID)
	if err != nil || !ok {
		return nil, err
	}
	name, err := s.orgName(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return []orgctx.Choice{{ID: orgID, Name: name}}, nil
}

func (s *Server) orgName(ctx context.Context, orgID uuid.UUID) (string, error) {
	var name string
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT name FROM orgs WHERE id = $1`, orgID).Scan(&name); err != nil {
		return "", fmt.Errorf("find org: %w", err)
	}
	return name, nil
}

// orgs are those the user can connect an app to: the ones they own.
func (s *Server) orgs(ctx context.Context, userID uuid.UUID) ([]orgctx.Choice, error) {
	o := s.cfg.Store.o
	if !o.Orgs || slices.Contains(o.BlockedUsers, userID) {
		return nil, nil
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `
		SELECT o.id, o.name FROM memberships m JOIN orgs o ON o.id = m.org_id
		WHERE m.user_id = $1 AND m.role = 'owner' ORDER BY o.name, o.id LIMIT 100`, userID)
	if err != nil {
		return nil, fmt.Errorf("owned orgs: %w", err)
	}
	defer rows.Close()
	var out []orgctx.Choice
	for rows.Next() {
		var choice orgctx.Choice
		if err := rows.Scan(&choice.ID, &choice.Name); err != nil {
			return nil, fmt.Errorf("owned orgs: %w", err)
		}
		if !slices.Contains(o.BlockedOrgs, choice.ID) {
			out = append(out, choice)
		}
	}
	return out, rows.Err()
}

func (s *Server) email(ctx context.Context, userID uuid.UUID) (string, error) {
	var email string
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email); err != nil {
		return "", fmt.Errorf("find user: %w", err)
	}
	return email, nil
}

func (s *Server) authorizePage(c *fiber.Ctx) error {
	ctx := c.UserContext()
	r, err := s.parse(ctx, string(c.Request().URI().QueryString()))
	if errors.Is(err, errBadRequest) {
		return s.badRequest(c)
	}
	if err != nil {
		return err
	}
	if r.oauthError != "" {
		return s.back(c, r, url.Values{"error": {r.oauthError}, "error_description": {r.errDescription}})
	}
	userID, err := s.cfg.SignedIn(c, s.cfg.DB)
	if err != nil {
		return err
	}
	if userID == uuid.Nil {
		return s.logInFirst(c, r)
	}

	return s.showConsent(c, r, userID, fiber.StatusOK, "")
}

// showConsent is the page that asks a signed-in user. problem is why their last
// Allow was refused.
func (s *Server) showConsent(c *fiber.Ctx, r request, userID uuid.UUID, status int, problem string) error {
	ctx := c.UserContext()
	var err error
	data := consentData{App: s.cfg.App, Client: r.client.name, Fields: r.values, UsesOrgs: s.cfg.Store.o.Orgs, Problem: problem}
	origin, host := originAndHost(r.redirect)
	data.Host = host
	if data.Email, err = s.email(ctx, userID); err != nil {
		return err
	}
	if data.UsesOrgs {
		if data.Fixed = r.org != uuid.Nil; data.Fixed {
			data.Orgs, err = s.ownedOrg(ctx, userID, r.org)
		} else {
			data.Orgs, err = s.orgs(ctx, userID)
		}
		if err != nil {
			return err
		}
		data.Allowed = len(data.Orgs) > 0
	} else if data.Allowed, err = s.cfg.Store.allowed(ctx, s.cfg.DB, userID, uuid.Nil); err != nil {
		return err
	}
	if !data.Allowed {
		status = fiber.StatusForbidden
	} else if s.cfg.SecondFactor != nil {
		if data.NeedsCode, err = s.cfg.SecondFactor.Enabled(ctx, userID); err != nil {
			return err
		}
	}
	// Posting the form redirects to the client.
	httpx.AllowFormAction(c, origin)
	return s.page(c, status, data)
}

// logInFirst keeps the request in a short cookie and goes to log in, where
// AfterLogin brings the person back.
func (s *Server) logInFirst(c *fiber.Ctx, r request) error {
	s.keep(c, r)
	return c.Redirect("/login", fiber.StatusSeeOther)
}

func (s *Server) keep(c *fiber.Ctx, r request) {
	c.Cookie(&fiber.Cookie{
		Name: requestCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(r.values.Encode())),
		Path: "/", MaxAge: int(requestLifetime / time.Second), HTTPOnly: true,
		Secure: s.cfg.SecureCookies, SameSite: fiber.CookieSameSiteLaxMode,
	})
}

// AfterLogin is where to send someone who has just logged in: back to the
// authorization request they came from, or fallback. The path is fixed, so the
// cookie can't send them anywhere else, and the request is checked again there.
func AfterLogin(c *fiber.Ctx, fallback string) string {
	value := c.Cookies(requestCookie)
	if value == "" {
		return fallback
	}
	c.Cookie(&fiber.Cookie{Name: requestCookie, Path: "/", Expires: time.Unix(1, 0), HTTPOnly: true,
		SameSite: fiber.CookieSameSiteLaxMode})
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return fallback
	}
	q, err := url.ParseQuery(string(raw))
	if err != nil || q.Get("client_id") == "" {
		return fallback
	}
	return AuthorizePath + "?" + q.Encode()
}

// decide is the consent page's buttons.
func (s *Server) decide(c *fiber.Ctx) error {
	ctx := c.UserContext()
	if len(c.BodyRaw()) > maxForm {
		return fiber.NewError(fiber.StatusRequestEntityTooLarge, "The request is too large.")
	}
	if mediaType(c) != fiber.MIMEApplicationForm {
		return s.badRequest(c)
	}
	r, err := s.parse(ctx, string(c.BodyRaw()))
	if errors.Is(err, errBadRequest) {
		return s.badRequest(c)
	}
	if err != nil {
		return err
	}
	if r.oauthError != "" {
		return s.back(c, r, url.Values{"error": {r.oauthError}, "error_description": {r.errDescription}})
	}
	userID, err := s.cfg.SignedIn(c, s.cfg.DB)
	if err != nil {
		return err
	}
	if userID == uuid.Nil {
		return fiber.NewError(fiber.StatusUnauthorized, "Log in first.")
	}

	// From the body only: c.FormValue would read the query first.
	form, err := url.ParseQuery(string(c.BodyRaw()))
	if err != nil {
		return s.badRequest(c)
	}
	switch form.Get("decision") {
	case "cancel":
		return s.back(c, r, url.Values{"error": {"access_denied"}})
	case "logout":
		if err := s.cfg.Logout(c); err != nil {
			return err
		}
		return s.logInFirst(c, r)
	case "allow":
	default:
		return s.badRequest(c)
	}

	var org uuid.NullUUID
	if s.cfg.Store.o.Orgs {
		// An org's address decides the org. A form value may only agree with it.
		id := r.org
		if sent := form.Get("org_id"); sent != "" || id == uuid.Nil {
			picked, err := uuid.Parse(sent)
			if err != nil || id != uuid.Nil && picked != id {
				return errNotYours
			}
			id = picked
		}
		org = uuid.NullUUID{UUID: id, Valid: true}
	}
	ok, err := s.cfg.Store.allowed(ctx, s.cfg.DB, userID, org.UUID)
	if err != nil {
		return err
	}
	if !ok {
		return errNotYours
	}
	if s.cfg.SecondFactor != nil {
		on, err := s.cfg.SecondFactor.Enabled(ctx, userID)
		if err != nil {
			return err
		}
		if on {
			if err := s.cfg.SecondFactor.Check(ctx, userID, form.Get(codeField)); err != nil {
				message, theirs := twofactor.Message(err)
				if !theirs {
					return err
				}
				status := fiber.StatusUnprocessableEntity
				if errors.Is(err, twofactor.ErrTooManyTries) {
					status = fiber.StatusTooManyRequests
				}
				return s.showConsent(c, r, userID, status, message)
			}
		}
	}
	code, err := s.grant(c, r, userID, org, form.Get("allow_write") == "1")
	if err != nil {
		return err
	}
	return s.back(c, r, url.Values{"code": {code}})
}

var errNotYours = fiber.NewError(fiber.StatusForbidden, "Only an owner can connect an app, and the demo account can't.")

// grant records the Allow and returns the code the client exchanges for tokens.
func (s *Server) grant(c *fiber.Ctx, r request, userID uuid.UUID, org uuid.NullUUID, write bool) (string, error) {
	ctx := c.UserContext()
	code, err := apikey.Generate(s.cfg.Store.codePrefix())
	if err != nil {
		return "", err
	}
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("allow: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := s.recheck(c, tx, userID, org); err != nil {
		return "", err
	}
	now, id := s.cfg.Now(), uuid.New()
	_, host := originAndHost(r.redirect)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oauth_grants (id, user_id, org_id, client_id, client_name, redirect_host, can_write, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id, userID, org, r.client.id, r.client.name, host, write, now); err != nil {
		return "", fmt.Errorf("allow: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oauth_tokens (token_hash, grant_id, user_id, org_id, kind, expires_at, created_at, redirect_uri, code_challenge)
		VALUES ($1, $2, $3, $4, 'code', $5, $6, $7, $8)`,
		apikey.Hash(code), id, userID, org, now.Add(CodeLifetime), now, r.redirect, r.challenge); err != nil {
		return "", fmt.Errorf("allow: %w", err)
	}
	return code, tx.Commit()
}

// recheck repeats the consent post's checks inside the grant's transaction,
// with the rows locked. A password change and sign out everywhere update the
// user row, and a demotion the membership, so each either finished before this,
// and is seen, or waits and then ends the grant made here.
//
// Everything here goes through tx. Those waiting writers may hold every other
// connection in the pool.
func (s *Server) recheck(c *fiber.Ctx, tx *sql.Tx, userID uuid.UUID, org uuid.NullUUID) error {
	ctx := c.UserContext()
	var id uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = $1 FOR SHARE`, userID).Scan(&id); err != nil {
		return fmt.Errorf("lock user: %w", err)
	}
	signedIn, err := s.cfg.SignedIn(c, tx)
	if err != nil {
		return err
	}
	if signedIn != userID {
		return fiber.NewError(fiber.StatusUnauthorized, "Log in first.")
	}
	if s.cfg.Store.o.Orgs {
		err := tx.QueryRowContext(ctx, `SELECT user_id FROM memberships WHERE user_id = $1 AND org_id = $2 FOR SHARE`,
			userID, org).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return errNotYours
		}
		if err != nil {
			return fmt.Errorf("lock membership: %w", err)
		}
	}
	ok, err := s.cfg.Store.allowed(ctx, tx, userID, org.UUID)
	if err != nil {
		return err
	}
	if !ok {
		return errNotYours
	}
	return nil
}
