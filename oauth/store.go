// Package oauth lets an MCP client such as Claude or ChatGPT connect to an app
// by signing in, instead of with a pasted API token. It is a small OAuth 2.1
// authorization server: dynamic client registration (RFC 7591), the
// authorization code flow with PKCE, and rotating refresh tokens. Clients are
// public (they hold no secret), and only the redirect addresses listed in
// redirect.go can be registered.
//
// A grant is one person's "Allow". In an app with orgs it is for one org, and
// lives only while that person owns it. Only a SHA-256 of a code or token is
// stored.
//
// The app's migration makes three tables:
//
//   - oauth_clients(id, name, redirect_uris jsonb, created_at)
//   - oauth_grants(id, user_id, org_id, client_id, client_name, redirect_host,
//     can_write, created_at, last_used_at, revoked_at)
//   - oauth_tokens(token_hash, grant_id, user_id, org_id, kind, expires_at,
//     used_at, retried_at, created_at,
//     redirect_uri, code_challenge)
//
// org_id is null in an app with no orgs. With orgs, a foreign key from a grant
// to memberships, cascading, ends a removed member's grants, and a trigger on a
// role change ends a demoted owner's. A trigger on users.password_hash revokes
// a user's grants when the password changes, however it changes. The app calls
// Store.RevokeUser when it signs a user out everywhere.
package oauth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/mcpauth"
)

const (
	// CodeLifetime is how long an authorization code can be exchanged.
	CodeLifetime = time.Minute
	// AccessLifetime is how long an access token works.
	AccessLifetime = time.Hour
	// RefreshLifetime is how long a connection can sit idle before it ends.
	// Each refresh starts it again; there is no overall limit.
	RefreshLifetime = 60 * 24 * time.Hour
	// RetryWindow is how long a spent refresh token still works, so a client
	// that retries after a lost answer is not disconnected. It gets one such
	// retry. Used again, or later than that, it ends the grant.
	RetryWindow = time.Minute
	// MaxListed is the most connected apps one Settings page shows.
	MaxListed = 100
)

// ErrExpired means a token that was issued and no longer works: expired,
// disconnected, or its user may not use it now. It wraps apikey.ErrNoToken.
var ErrExpired = mcpauth.ErrExpired

// Options is what the app's tables and accounts look like.
type Options struct {
	// Name starts every token ("desk" makes "deskat_..." access tokens). It
	// must not make a token that starts with the app's API token prefix.
	Name string
	// Orgs is set for an app with orgs and memberships. A grant then needs its
	// user to own its org, checked on every use.
	Orgs bool
	// BlockedUsers and BlockedOrgs can never be connected: demo accounts.
	BlockedUsers []uuid.UUID
	BlockedOrgs  []uuid.UUID
}

// Store reads and writes grants.
type Store struct{ o Options }

// New returns the Store for an app.
func New(o Options) Store {
	if o.Name == "" {
		panic("oauth: New needs a Name")
	}
	return Store{o}
}

func (s Store) accessPrefix() string  { return s.o.Name + "at_" }
func (s Store) refreshPrefix() string { return s.o.Name + "rt_" }
func (s Store) codePrefix() string    { return s.o.Name + "ac_" }

// Owns reports whether secret is shaped like one of this app's access tokens,
// so a caller can tell it from an API token.
func (s Store) Owns(secret string) bool { return strings.HasPrefix(secret, s.accessPrefix()) }

// Grant is one connected app. OrgID is uuid.Nil in an app with no orgs.
type Grant struct {
	ID, UserID, OrgID uuid.UUID
	CanWrite          bool
	ClientName        string
	RedirectHost      string
	Email             string // set by List
	CreatedAt         time.Time
	LastUsedAt        *time.Time
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// allowed reports whether userID may hold a grant on orgID right now.
func (s Store) allowed(ctx context.Context, q querier, userID, orgID uuid.UUID) (bool, error) {
	if slices.Contains(s.o.BlockedUsers, userID) || userID == uuid.Nil {
		return false, nil
	}
	if !s.o.Orgs {
		return true, nil
	}
	if slices.Contains(s.o.BlockedOrgs, orgID) {
		return false, nil
	}
	var owner bool
	err := q.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id = $1 AND org_id = $2 AND role = 'owner')`,
		userID, orgID).Scan(&owner)
	if err != nil {
		return false, fmt.Errorf("check owner: %w", err)
	}
	return owner, nil
}

// Authenticate returns the grant behind an access token and records the use.
// An unknown token is apikey.ErrNoToken; one that no longer works is ErrExpired.
func (s Store) Authenticate(ctx context.Context, db *sql.DB, secret string, now time.Time) (Grant, error) {
	var (
		g             Grant
		org           uuid.NullUUID
		used, revoked sql.NullTime
		expires       time.Time
	)
	err := db.QueryRowContext(ctx, `
		SELECT g.id, g.user_id, g.org_id, g.can_write, g.client_name, g.redirect_host,
		       g.created_at, g.last_used_at, g.revoked_at, t.expires_at
		FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id
		WHERE t.token_hash = $1 AND t.kind = 'access'`, apikey.Hash(secret)).
		Scan(&g.ID, &g.UserID, &org, &g.CanWrite, &g.ClientName, &g.RedirectHost,
			&g.CreatedAt, &used, &revoked, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, apikey.ErrNoToken
	}
	if err != nil {
		return Grant{}, fmt.Errorf("find access token: %w", err)
	}
	g.OrgID = org.UUID
	if revoked.Valid || !expires.After(now) {
		return Grant{}, ErrExpired
	}
	ok, err := s.allowed(ctx, db, g.UserID, g.OrgID)
	if err != nil {
		return Grant{}, err
	}
	if !ok {
		return Grant{}, ErrExpired
	}
	if used.Valid {
		g.LastUsedAt = &used.Time
	}
	if !used.Valid || now.Sub(used.Time) >= apikey.TouchEvery {
		if _, err := db.ExecContext(ctx, `UPDATE oauth_grants SET last_used_at = $2 WHERE id = $1`, g.ID, now); err != nil {
			return Grant{}, fmt.Errorf("touch grant: %w", err)
		}
		g.LastUsedAt = &now
	}
	return g, nil
}

// list returns the connected apps of one org, or of one user in an app with no
// orgs. One that was allowed and never connected, or has sat idle too long, is
// not listed.
func (s Store) list(ctx context.Context, db *sql.DB, userID, orgID uuid.UUID, now time.Time) ([]Grant, error) {
	where, id := `g.user_id = $1`, userID
	join := ``
	if s.o.Orgs {
		where, id = `g.org_id = $1`, orgID
		join = `JOIN memberships m ON m.user_id = g.user_id AND m.org_id = g.org_id AND m.role = 'owner'`
	}
	rows, err := db.QueryContext(ctx, `
		SELECT g.id, g.user_id, g.org_id, g.can_write, g.client_name, g.redirect_host, u.email,
		       g.created_at, g.last_used_at
		FROM oauth_grants g JOIN users u ON u.id = g.user_id `+join+`
		WHERE `+where+` AND g.revoked_at IS NULL AND EXISTS (
			SELECT 1 FROM oauth_tokens t WHERE t.grant_id = g.id AND t.kind = 'refresh' AND t.expires_at > $2)
		ORDER BY g.created_at DESC, g.id LIMIT $3`, id, now, MaxListed)
	if err != nil {
		return nil, fmt.Errorf("list grants: %w", err)
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var g Grant
		var org uuid.NullUUID
		var used sql.NullTime
		if err := rows.Scan(&g.ID, &g.UserID, &org, &g.CanWrite, &g.ClientName, &g.RedirectHost, &g.Email,
			&g.CreatedAt, &used); err != nil {
			return nil, fmt.Errorf("list grants: %w", err)
		}
		g.OrgID = org.UUID
		if used.Valid {
			g.LastUsedAt = &used.Time
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// revoke ends one grant of the org, or of the user in an app with no orgs. It
// reports false when there is no such live grant there.
func (s Store) revoke(ctx context.Context, db *sql.DB, id, userID, orgID uuid.UUID, now time.Time) (bool, error) {
	column, owner := "user_id", userID
	if s.o.Orgs {
		column, owner = "org_id", orgID
	}
	res, err := db.ExecContext(ctx,
		`UPDATE oauth_grants SET revoked_at = $3 WHERE id = $1 AND `+column+` = $2 AND revoked_at IS NULL`, id, owner, now)
	if err != nil {
		return false, fmt.Errorf("disconnect: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RevokeUser ends every grant the user made, in every org. Call it in the
// transaction that signs them out everywhere.
func (s Store) RevokeUser(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE oauth_grants SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return fmt.Errorf("disconnect apps: %w", err)
	}
	return nil
}
