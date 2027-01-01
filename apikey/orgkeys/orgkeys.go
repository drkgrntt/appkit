// Package orgkeys keeps API tokens that each work in exactly one org.
//
// It expects these tables:
//   - api_tokens (id, org_id, name, token_hash, can_write, created_by_user_id,
//     last_used_at, revoked_at, created_at)
//   - users (id, email), to name who made a token
//   - memberships (user_id, org_id), to say whether they are still in the org
//
// The org always comes from the context (see orgctx), except in Authenticate,
// where the token itself decides it. Who may make or revoke a token is the
// app's to check before calling.
package orgkeys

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
	ID       uuid.UUID
	OrgID    uuid.UUID // the one org this token works in
	Name     string
	CanWrite bool
	// CreatedBy is the email of the person who made it; empty when unknown
	// (made before creators were recorded, or the account is gone). Only List
	// and Get fill it in.
	CreatedBy string
	// CreatorID is who made it, whether or not they are still in the org. Only
	// Authenticate fills it in.
	CreatorID uuid.NullUUID
	// ActorID is the creator while still a member of the org. Only Authenticate
	// fills it in.
	ActorID    uuid.NullUUID
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	CreatedAt  time.Time
}

// Store reads and writes one app's tokens.
type Store struct{ prefix string }

// New returns a Store whose tokens start with prefix, such as "myapp_".
func New(prefix string) Store {
	if prefix == "" {
		panic("orgkeys: no token prefix")
	}
	return Store{prefix}
}

// Create makes a token for the context's org, recorded as made by createdBy
// (uuid.Nil for none), and returns it. This is the only time it can be read.
func (s Store) Create(ctx context.Context, db *sql.DB, name string, canWrite bool, createdBy uuid.UUID) (string, error) {
	return s.create(ctx, db, name, canWrite, func() (uuid.NullUUID, error) {
		return uuid.NullUUID{UUID: createdBy, Valid: createdBy != uuid.Nil}, nil
	})
}

// CreateTx is Create inside the caller's transaction, for a token that must not
// be made unless something checked there still holds.
func (s Store) CreateTx(ctx context.Context, tx *sql.Tx, name string, canWrite bool, createdBy uuid.UUID) (string, error) {
	return s.create(ctx, tx, name, canWrite, func() (uuid.NullUUID, error) {
		return uuid.NullUUID{UUID: createdBy, Valid: createdBy != uuid.Nil}, nil
	})
}

// CreateByUser is Create recording the person in the context as the maker. It
// fails with orgctx.ErrNoUser when there is none.
func (s Store) CreateByUser(ctx context.Context, db *sql.DB, name string, canWrite bool) (string, error) {
	return s.create(ctx, db, name, canWrite, func() (uuid.NullUUID, error) {
		user, err := orgctx.UserFrom(ctx)
		return uuid.NullUUID{UUID: user, Valid: err == nil}, err
	})
}

// execer is a *sql.DB or a *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// maker is asked only after the name and org are known to be good.
func (s Store) create(ctx context.Context, db execer, name string, canWrite bool, maker func() (uuid.NullUUID, error)) (string, error) {
	name, err := apikey.CheckName(name)
	if err != nil {
		return "", err
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return "", err
	}
	by, err := maker()
	if err != nil {
		return "", err
	}
	secret, err := apikey.Generate(s.prefix)
	if err != nil {
		return "", err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO api_tokens (org_id, name, token_hash, can_write, created_by_user_id) VALUES ($1, $2, $3, $4, $5)`,
		org, name, apikey.Hash(secret), canWrite, by)
	if err != nil {
		return "", fmt.Errorf("create API token: %w", err)
	}
	return secret, nil
}

// List returns the org's tokens, live ones first, newest first.
func (s Store) List(ctx context.Context, db *sql.DB) ([]Token, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `
		SELECT t.id, t.name, t.can_write, COALESCE(u.email, ''), t.last_used_at, t.revoked_at, t.created_at
		FROM api_tokens t LEFT JOIN users u ON u.id = t.created_by_user_id
		WHERE t.org_id = $2
		ORDER BY t.revoked_at IS NOT NULL, t.created_at DESC, t.id LIMIT $1`, apikey.MaxList, org)
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Name, &t.CanWrite, &t.CreatedBy, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt); err != nil {
			return nil, fmt.Errorf("list API tokens: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Get returns one of the org's tokens, or apperr.ErrNotFound.
func (s Store) Get(ctx context.Context, db *sql.DB, id uuid.UUID) (Token, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return Token{}, err
	}
	t := Token{ID: id, OrgID: org}
	err = db.QueryRowContext(ctx,
		`SELECT t.name, t.can_write, COALESCE(u.email, ''), t.last_used_at, t.revoked_at, t.created_at
		FROM api_tokens t LEFT JOIN users u ON u.id = t.created_by_user_id
		WHERE t.id = $1 AND t.org_id = $2`, id, org).
		Scan(&t.Name, &t.CanWrite, &t.CreatedBy, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, apperr.ErrNotFound
	}
	if err != nil {
		return Token{}, fmt.Errorf("get API token: %w", err)
	}
	return t, nil
}

// Revoke turns one of the org's tokens off for good. Revoking twice keeps the
// first time.
func (s Store) Revoke(ctx context.Context, db *sql.DB, id uuid.UUID, now time.Time) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx,
		`UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1 AND org_id = $3`, id, now, org)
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

// RevokeCreatedBy revokes the org's live tokens that createdBy made, inside the
// caller's transaction, and returns how many it revoked. Tokens with no recorded
// creator are never touched, and neither are the person's tokens in other orgs.
func (s Store) RevokeCreatedBy(ctx context.Context, tx *sql.Tx, org, createdBy uuid.UUID) (int, error) {
	res, err := tx.ExecContext(ctx, `
		UPDATE api_tokens SET revoked_at = now()
		WHERE org_id = $1 AND created_by_user_id = $2 AND revoked_at IS NULL`, org, createdBy)
	if err != nil {
		return 0, fmt.Errorf("revoke API tokens: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// Authenticate returns the live token matching secret, or apikey.ErrNoToken. The
// token decides the org, so this is the one lookup that has no org to filter by;
// the result carries it for the caller to put in the context.
func (s Store) Authenticate(ctx context.Context, db *sql.DB, secret string, now time.Time) (Token, error) {
	var t Token
	if !strings.HasPrefix(secret, s.prefix) {
		return t, apikey.ErrNoToken
	}
	err := db.QueryRowContext(ctx, `
		SELECT id, org_id, name, can_write, last_used_at, created_at, created_by_user_id,
		       (SELECT m.user_id FROM memberships m WHERE m.user_id = t.created_by_user_id AND m.org_id = t.org_id)
		FROM api_tokens t
		WHERE token_hash = $1 AND revoked_at IS NULL`, apikey.Hash(secret)).
		Scan(&t.ID, &t.OrgID, &t.Name, &t.CanWrite, &t.LastUsedAt, &t.CreatedAt, &t.CreatorID, &t.ActorID)
	if errors.Is(err, sql.ErrNoRows) {
		return t, apikey.ErrNoToken
	}
	if err != nil {
		return t, fmt.Errorf("find API token: %w", err)
	}
	if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) >= apikey.TouchEvery {
		if _, err := db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = $2 WHERE id = $1 AND org_id = $3`, t.ID, now, t.OrgID); err != nil {
			return t, fmt.Errorf("mark API token used: %w", err)
		}
		t.LastUsedAt = &now
	}
	return t, nil
}
