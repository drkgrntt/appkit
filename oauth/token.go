package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/mail"
)

// refusal is a token request that is refused, as RFC 6749 names it.
type refusal struct {
	status            int
	code, description string
}

func (r *refusal) Error() string { return r.code }

func refuse(code, description string) error {
	return &refusal{fiber.StatusBadRequest, code, description}
}

// errGrant is every dead code or token: the client starts over.
var errGrant = refuse("invalid_grant", "That code or token no longer works.")

// token exchanges a code, or a refresh token, for a new pair.
func (s *Server) token(c *fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, "no-store")
	if len(c.BodyRaw()) > maxForm {
		return oauthError(c, fiber.StatusRequestEntityTooLarge, "invalid_request", "The request is too large.")
	}
	access, refresh, err := s.issue(c)
	var r *refusal
	if errors.As(err, &r) {
		// Only a request that is also bad is slowed down: everyone on one of
		// these clients shares its addresses.
		if s.failed.Blocked(c) {
			return oauthError(c, fiber.StatusTooManyRequests, "slow_down", "Too many failed requests. Wait a few minutes.")
		}
		s.failed.Fail(c)
		return oauthError(c, r.status, r.code, r.description)
	}
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(AccessLifetime / time.Second),
		"refresh_token": refresh,
	})
}

// storedToken is a code or refresh token and its grant.
type storedToken struct {
	grantID, userID, clientID uuid.UUID
	org                       uuid.NullUUID
	expires                   time.Time
	used, retried, revoked    sql.NullTime
	redirect, challenge       string
}

func (s *Server) issue(c *fiber.Ctx) (string, string, error) {
	ctx := c.UserContext()
	form, err := url.ParseQuery(string(c.BodyRaw()))
	if mediaType(c) != fiber.MIMEApplicationForm || err != nil {
		return "", "", refuse("invalid_request", "Send a form.")
	}
	for _, v := range form {
		if len(v) > 1 {
			return "", "", refuse("invalid_request", "A parameter was sent twice.")
		}
	}
	kind := ""
	switch form.Get("grant_type") {
	case "authorization_code":
		kind = "code"
	case "refresh_token":
		kind = "refresh"
	case "":
		return "", "", refuse("invalid_request", "Send grant_type.")
	default:
		return "", "", refuse("unsupported_grant_type", "Use authorization_code or refresh_token.")
	}
	secret := form.Get("code")
	if kind == "refresh" {
		secret = form.Get("refresh_token")
	}
	if secret == "" || kind == "code" && (form.Get("redirect_uri") == "" || form.Get("code_verifier") == "") {
		return "", "", refuse("invalid_request", "A parameter is missing.")
	}
	cl, err := s.client(ctx, form.Get("client_id"))
	if errors.Is(err, errNoClient) {
		return "", "", &refusal{fiber.StatusUnauthorized, "invalid_client", "Unknown client."}
	}
	if err != nil {
		return "", "", err
	}
	// The org of the resource named, if it names one; checked against the
	// grant's below.
	var only uuid.UUID
	if form.Has("resource") {
		org, ok := s.resourceOrg(form.Get("resource"))
		if !ok {
			return "", "", refuse("invalid_target", "Unknown resource.")
		}
		only = org
	}

	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", "", fmt.Errorf("token: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	hash, now := apikey.Hash(secret), s.cfg.Now()
	var t storedToken
	err = tx.QueryRowContext(ctx, `
		SELECT g.id, g.user_id, g.org_id, g.client_id, g.revoked_at, t.expires_at, t.used_at, t.retried_at, t.redirect_uri, t.code_challenge
		FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id
		WHERE t.token_hash = $1 AND t.kind = $2`, hash, kind).
		Scan(&t.grantID, &t.userID, &t.org, &t.clientID, &t.revoked, &t.expires, &t.used, &t.retried, &t.redirect, &t.challenge)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", errGrant
	}
	if err != nil {
		return "", "", fmt.Errorf("token: %w", err)
	}
	if t.clientID != cl.id {
		return "", "", errGrant
	}
	if kind == "code" {
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		n := len(form.Get("code_verifier"))
		if form.Get("redirect_uri") != t.redirect || n < 43 || n > 128 ||
			subtle.ConstantTimeCompare([]byte(challenge), []byte(t.challenge)) != 1 {
			return "", "", errGrant
		}
	}
	// A code or refresh token spent once is in two places. End the grant, but
	// for a refresh retried right away, once.
	if t.used.Valid && (kind == "code" || t.retried.Valid || now.Sub(t.used.Time) > RetryWindow) {
		return "", "", s.endGrant(ctx, tx, t.grantID, now)
	}
	if t.revoked.Valid || !t.expires.After(now) {
		return "", "", errGrant
	}
	ok, err := s.cfg.Store.allowed(ctx, tx, t.userID, t.org.UUID)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", errGrant
	}
	// Refused before anything is spent.
	if only != uuid.Nil && only != t.org.UUID {
		return "", "", refuse("invalid_target", "That connection is for another organization.")
	}
	spent := false
	if !t.used.Valid {
		if spent, err = mark(ctx, tx,
			`UPDATE oauth_tokens SET used_at = $2 WHERE token_hash = $1 AND used_at IS NULL`, hash, now); err != nil {
			return "", "", err
		}
	}
	// It was spent before, or by another request since the read above. A code
	// has no second use; a refresh token has one retry.
	if !spent {
		retried := false
		if kind == "refresh" {
			if retried, err = mark(ctx, tx,
				`UPDATE oauth_tokens SET retried_at = $2 WHERE token_hash = $1 AND retried_at IS NULL`, hash, now); err != nil {
				return "", "", err
			}
		}
		if !retried {
			return "", "", s.endGrant(ctx, tx, t.grantID, now)
		}
	}

	access, refresh, err := s.newPair(ctx, tx, t, now)
	if err != nil {
		return "", "", err
	}
	if err := tx.Commit(); err != nil {
		return "", "", fmt.Errorf("token: %w", err)
	}
	if kind == "code" {
		s.notify(ctx, t.grantID)
	}
	return access, refresh, nil
}

// mark runs an update of one token and reports whether it was the one to do it.
func mark(ctx context.Context, tx *sql.Tx, query, hash string, now time.Time) (bool, error) {
	res, err := tx.ExecContext(ctx, query, hash, now)
	if err != nil {
		return false, fmt.Errorf("spend token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("spend token: %w", err)
	}
	return n == 1, nil
}

// endGrant revokes a grant, keeping that even though the request is refused.
func (s *Server) endGrant(ctx context.Context, tx *sql.Tx, grantID uuid.UUID, now time.Time) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE oauth_grants SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, grantID, now); err != nil {
		return fmt.Errorf("end grant: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("end grant: %w", err)
	}
	return errGrant
}

func (s *Server) newPair(ctx context.Context, tx *sql.Tx, t storedToken, now time.Time) (string, string, error) {
	access, err := apikey.Generate(s.cfg.Store.accessPrefix())
	if err != nil {
		return "", "", err
	}
	refresh, err := apikey.Generate(s.cfg.Store.refreshPrefix())
	if err != nil {
		return "", "", err
	}
	// Tokens are kept a day past expiry, so one just expired is still known as
	// that and not taken for a guess.
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE grant_id = $1 AND expires_at < $2`,
		t.grantID, now.Add(-24*time.Hour)); err != nil {
		return "", "", fmt.Errorf("drop old tokens: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oauth_tokens (token_hash, grant_id, user_id, org_id, kind, expires_at, created_at)
		VALUES ($1, $3, $4, $5, 'access', $6, $8), ($2, $3, $4, $5, 'refresh', $7, $8)`,
		apikey.Hash(access), apikey.Hash(refresh), t.grantID, t.userID, t.org,
		now.Add(AccessLifetime), now.Add(RefreshLifetime), now); err != nil {
		return "", "", fmt.Errorf("new tokens: %w", err)
	}
	return access, refresh, nil
}

// notify emails the user that an app connected, after the response.
func (s *Server) notify(ctx context.Context, grantID uuid.UUID) {
	if s.cfg.Mail == nil || s.cfg.Tasks == nil {
		return
	}
	if on, ok := s.cfg.Mail.(interface{ Enabled() bool }); ok && !on.Enabled() {
		return
	}
	var to, name, host string
	var write bool
	if err := s.cfg.DB.QueryRowContext(ctx, `
		SELECT u.email, g.client_name, g.redirect_host, g.can_write
		FROM oauth_grants g JOIN users u ON u.id = g.user_id WHERE g.id = $1`, grantID).
		Scan(&to, &name, &host, &write); err != nil {
		slog.ErrorContext(ctx, "connected app notice", "error", err)
		return
	}
	can := "read"
	if write {
		can = "read and change"
	}
	msg := mail.Message{
		To: to, FromName: s.cfg.App, NoTracking: true,
		Subject: "An app was connected to " + s.cfg.App,
		Text: fmt.Sprintf("An app calling itself %q, at %s, can now %s your %s data.\n\n"+
			"If this wasn't you, disconnect it under Settings, then change your password:\n%s/settings\n",
			name, host, can, s.cfg.App, s.base),
	}
	s.cfg.Tasks.Run(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.cfg.Mail.Send(ctx, msg); err != nil {
			slog.ErrorContext(ctx, "connected app notice", "error", err)
		}
	})
}
