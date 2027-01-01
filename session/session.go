// Package session keeps signed-in browser sessions: how a token is made and
// hashed, how long it lasts, when it is replaced and the cookie that carries it.
//
// The records are kept by session/orgsessions (one org at a time) or
// session/usersessions (no orgs). Both expect a sessions table with id,
// user_id, token_hash, previous_token_hash, previous_valid_until, rotated_at
// and expires_at. This package holds what is the same for both.
//
// Only the hash of a token is stored.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	// Lifetime runs from the last rotation, so regular use stays signed in.
	Lifetime = 30 * 24 * time.Hour
	// RotateAfter is how often the cookie's token is replaced.
	RotateAfter = 24 * time.Hour
	// Overlap is how long the previous token still works after a rotation, so
	// requests already in flight don't sign the person out.
	Overlap = 5 * time.Minute
)

// Querier is what finding a session needs: a *sql.DB, or a *sql.Tx to look
// without taking another connection.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ErrNoSession means the token belongs to no live session.
var ErrNoSession = errors.New("no session")

// Session is one signed-in browser.
type Session struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash string
	RotatedAt time.Time
}

// Hash is what is stored in place of a token.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewToken makes a token for a cookie and the hash to store for it.
func NewToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, Hash(token), nil
}

// NeedsRotation is true only for the current token; the previous one is just
// riding out its overlap.
func (v Session) NeedsRotation(token string, now time.Time) bool {
	return v.TokenHash == Hash(token) && now.Sub(v.RotatedAt) >= RotateAfter
}

// Rotate swaps in a new token and extends the session. rotated is false, with
// no error, if another request got there first.
func Rotate(ctx context.Context, db *sql.DB, v Session, now time.Time) (token string, rotated bool, err error) {
	token, hash, err := NewToken()
	if err != nil {
		return "", false, err
	}
	res, err := db.ExecContext(ctx, `
		UPDATE sessions
		SET token_hash = $3, previous_token_hash = token_hash, previous_valid_until = $4,
		    rotated_at = $5, expires_at = $6
		WHERE id = $1 AND token_hash = $2`,
		v.ID, v.TokenHash, hash, now.Add(Overlap), now, now.Add(Lifetime))
	if err != nil {
		return "", false, fmt.Errorf("rotate session: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return "", false, err
	}
	return token, true, nil
}

// Delete signs out the browser holding this token, current or previous.
func Delete(ctx context.Context, db *sql.DB, token string) error {
	if token == "" {
		return nil
	}
	_, err := db.ExecContext(ctx,
		`DELETE FROM sessions WHERE token_hash = $1 OR previous_token_hash = $1`, Hash(token))
	return err
}
