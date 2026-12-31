// Package userkeys keeps API tokens that each belong to one user, for apps with
// no orgs. A new token can be given a lifetime.
//
// It expects api_tokens (id, user_id, name, token_hash, can_write, last_used_at,
// revoked_at, expires_at, created_at). The caller says which user is acting;
// refusing an account that may not make or revoke tokens, such as a shared demo
// login, is the app's to do before calling.
package userkeys

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/orgctx"
)

// Token is one token's record. The token itself is not kept.
type Token struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	Name       string
	CanWrite   bool
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	// ExpiresAt is nil for a token that never lapses.
	ExpiresAt *time.Time
	CreatedAt time.Time
}

// Expired reports whether the token has lapsed at now.
func (t Token) Expired(now time.Time) bool {
	return t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)
}

// Store reads and writes one app's tokens.
type Store struct {
	prefix   string
	lifetime time.Duration
}

// New returns a Store whose tokens start with prefix and work for lifetime.
func New(prefix string, lifetime time.Duration) Store {
	if prefix == "" || lifetime <= 0 {
		panic("userkeys: no token prefix or lifetime")
	}
	return Store{prefix, lifetime}
}

// Create makes a token for user that expires the store's lifetime after now, and
// returns it. This is the only time it can be read.
func (s Store) Create(ctx context.Context, db *sql.DB, user uuid.UUID, name string, canWrite bool, now time.Time) (string, error) {
	if user == uuid.Nil {
		return "", orgctx.ErrNoUser
	}
	name, err := apikey.CheckName(name)
	if err != nil {
		return "", err
	}
	secret, err := apikey.Generate(s.prefix)
	if err != nil {
		return "", err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO api_tokens (user_id, name, token_hash, can_write, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		user, name, apikey.Hash(secret), canWrite, now.Add(s.lifetime))
	if err != nil {
		return "", fmt.Errorf("create API token: %w", err)
	}
	return secret, nil
}

// List returns the user's tokens, live ones first, newest first.
func (s Store) List(ctx context.Context, db *sql.DB, user uuid.UUID) ([]Token, error) {
	if user == uuid.Nil {
		return nil, orgctx.ErrNoUser
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id, name, can_write, last_used_at, revoked_at, expires_at, created_at FROM api_tokens
		WHERE user_id = $1
		ORDER BY revoked_at IS NOT NULL, created_at DESC, id LIMIT $2`, user, apikey.MaxList)
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Name, &t.CanWrite, &t.LastUsedAt, &t.RevokedAt, &t.ExpiresAt, &t.CreatedAt); err != nil {
			return nil, fmt.Errorf("list API tokens: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Get returns one of the user's tokens, or apperr.ErrNotFound.
func (s Store) Get(ctx context.Context, db *sql.DB, user, id uuid.UUID) (Token, error) {
	if user == uuid.Nil {
		return Token{}, orgctx.ErrNoUser
	}
	t := Token{ID: id, UserID: user}
	err := db.QueryRowContext(ctx,
		`SELECT name, can_write, last_used_at, revoked_at, expires_at, created_at FROM api_tokens WHERE id = $1 AND user_id = $2`, id, user).
		Scan(&t.Name, &t.CanWrite, &t.LastUsedAt, &t.RevokedAt, &t.ExpiresAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, apperr.ErrNotFound
	}
	if err != nil {
		return Token{}, fmt.Errorf("get API token: %w", err)
	}
	return t, nil
}

// Revoke turns one of the user's tokens off for good. Revoking twice keeps the
// first time.
func (s Store) Revoke(ctx context.Context, db *sql.DB, user, id uuid.UUID, now time.Time) error {
	if user == uuid.Nil {
		return orgctx.ErrNoUser
	}
	res, err := db.ExecContext(ctx,
		`UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1 AND user_id = $3`, id, now, user)
	if err != nil {
		return fmt.Errorf("revoke API token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke API token: %w", err)
	}
	if n == 0 {
		return apperr.ErrNotFound
	}
	return nil
}

// RevokeAll turns off every live token of one user, inside the caller's
// transaction.
func (s Store) RevokeAll(ctx context.Context, tx *sql.Tx, user uuid.UUID) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, user); err != nil {
		return fmt.Errorf("revoke API tokens: %w", err)
	}
	return nil
}

// Authenticate returns the live, unexpired token matching secret, or
// apikey.ErrNoToken.
func (s Store) Authenticate(ctx context.Context, db *sql.DB, secret string, now time.Time) (Token, error) {
	var t Token
	if !strings.HasPrefix(secret, s.prefix) {
		return t, apikey.ErrNoToken
	}
	// The token itself proves whose it is, so this is the one lookup with no user.
	err := db.QueryRowContext(ctx, `
		-- tenant:exempt a token hash is unique across users and names its owner
		SELECT id, user_id, name, can_write, last_used_at, expires_at, created_at FROM api_tokens
		WHERE token_hash = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)`, apikey.Hash(secret), now).
		Scan(&t.ID, &t.UserID, &t.Name, &t.CanWrite, &t.LastUsedAt, &t.ExpiresAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return t, apikey.ErrNoToken
	}
	if err != nil {
		return t, fmt.Errorf("find API token: %w", err)
	}
	if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) >= apikey.TouchEvery {
		if _, err := db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = $2 WHERE id = $1 AND user_id = $3`, t.ID, now, t.UserID); err != nil {
			return t, fmt.Errorf("mark API token used: %w", err)
		}
		t.LastUsedAt = &now
	}
	return t, nil
}
