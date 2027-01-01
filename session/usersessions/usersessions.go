// Package usersessions keeps sessions for apps with no orgs: one belongs to a
// user and nothing else.
//
// It expects a sessions table with id, user_id, token_hash,
// previous_token_hash, previous_valid_until, rotated_at and expires_at.
// Rotating and signing out are in package session.
package usersessions

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/session"
)

// Create signs the user in and returns the token for their cookie.
func Create(ctx context.Context, db *sql.DB, userID uuid.UUID, now time.Time) (string, error) {
	token, hash, err := session.NewToken()
	if err != nil {
		return "", err
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO sessions (user_id, token_hash, rotated_at, expires_at)
		VALUES ($1, $2, $3, $4)`, userID, hash, now, now.Add(session.Lifetime))
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return token, nil
}

// Find accepts the current token or, briefly after a rotation, the previous
// one.
func Find(ctx context.Context, db session.Querier, token string, now time.Time) (session.Session, error) {
	if token == "" {
		return session.Session{}, session.ErrNoSession
	}
	var v session.Session
	err := db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, rotated_at FROM sessions
		WHERE expires_at > $2
		  AND (token_hash = $1 OR (previous_token_hash = $1 AND previous_valid_until > $2))`,
		session.Hash(token), now).Scan(&v.ID, &v.UserID, &v.TokenHash, &v.RotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return session.Session{}, session.ErrNoSession
	}
	if err != nil {
		return session.Session{}, fmt.Errorf("find session: %w", err)
	}
	return v, nil
}

// EndAll signs a user out everywhere, inside the caller's transaction.
func EndAll(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
	return err
}

// Prune removes everyone's expired sessions and returns how many.
func Prune(ctx context.Context, db *sql.DB, now time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, fmt.Errorf("prune sessions: %w", err)
	}
	return res.RowsAffected()
}
