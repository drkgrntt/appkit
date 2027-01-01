// Package orgsessions keeps sessions that each work in one org at a time.
//
// It expects these tables:
//   - sessions (id, user_id, org_id, token_hash, previous_token_hash,
//     previous_valid_until, rotated_at, expires_at, updated_at)
//   - memberships (user_id, org_id)
//   - orgs (id)
//
// A session is good only while its user is a member of its org. Rotating and
// signing out are in package session. What happens to sessions when a member is
// removed is the app's.
package orgsessions

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/session"
)

// Session is one signed-in browser.
type Session struct {
	session.Session
	OrgID uuid.UUID // the org the session is working in now
}

// Store reads and writes one app's sessions.
type Store struct{ notMember error }

// New returns a Store that reports notMember when a user is not in the org
// asked for.
func New(notMember error) Store {
	if notMember == nil {
		panic("orgsessions: no not-a-member error")
	}
	return Store{notMember}
}

// Create signs the user in to an org and returns the token for their cookie.
// The user must belong to the org.
func (s Store) Create(ctx context.Context, db *sql.DB, userID, orgID uuid.UUID, now time.Time) (string, error) {
	token, hash, err := session.NewToken()
	if err != nil {
		return "", err
	}
	var member bool
	err = db.QueryRowContext(ctx,
		`SELECT true FROM memberships WHERE user_id = $1 AND org_id = $2`, userID, orgID).Scan(&member)
	if errors.Is(err, sql.ErrNoRows) {
		return "", s.notMember
	}
	if err != nil {
		return "", err
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO sessions (user_id, org_id, token_hash, rotated_at, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, userID, orgID, hash, now, now.Add(session.Lifetime))
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return token, nil
}

// Find accepts the current token or, briefly after a rotation, the previous
// one.
func (s Store) Find(ctx context.Context, db session.Querier, token string, now time.Time) (Session, error) {
	if token == "" {
		return Session{}, session.ErrNoSession
	}
	var v Session
	err := db.QueryRowContext(ctx, `
		SELECT id, user_id, org_id, token_hash, rotated_at FROM sessions
		WHERE expires_at > $2
		  AND (token_hash = $1 OR (previous_token_hash = $1 AND previous_valid_until > $2))
		  AND EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = sessions.user_id AND m.org_id = sessions.org_id)`,
		session.Hash(token), now).Scan(&v.ID, &v.UserID, &v.OrgID, &v.TokenHash, &v.RotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, session.ErrNoSession
	}
	if err != nil {
		return Session{}, fmt.Errorf("find session: %w", err)
	}
	return v, nil
}

// Switch points a session at another org the session's user belongs to.
func (s Store) Switch(ctx context.Context, db *sql.DB, sessionID, userID, orgID uuid.UUID) error {
	res, err := db.ExecContext(ctx, `
		UPDATE sessions SET org_id = $3, updated_at = now()
		WHERE id = $1 AND user_id = $2
		  AND EXISTS (SELECT 1 FROM memberships WHERE user_id = $2 AND org_id = $3)`, sessionID, userID, orgID)
	if err != nil {
		return fmt.Errorf("switch org: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err == nil {
			err = s.notMember
		}
		return err
	}
	return nil
}

// EndAll signs an account out of every org, inside the caller's transaction.
//
// This and EndOthers and EndAllHeld are the statements on sessions that name no
// org, and an app's rule that every statement does must exempt them. Going org by org would miss a session
// that switched to an org already done.
func (s Store) EndAll(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
	return err
}

// Prune removes expired sessions, one org at a time, and returns how many.
func (s Store) Prune(ctx context.Context, db *sql.DB, now time.Time) (int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT id FROM orgs`)
	if err != nil {
		return 0, err
	}
	orgs, err := ids(rows)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, org := range orgs {
		res, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE org_id = $1 AND expires_at <= $2`, org, now)
		if err != nil {
			return total, fmt.Errorf("prune sessions: %w", err)
		}
		n, err := res.RowsAffected()
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// ids reads and closes rows of one uuid column.
func ids(rows *sql.Rows) ([]uuid.UUID, error) {
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// EndOthers signs an account out everywhere but the session keep, inside the
// caller's transaction. held is false, and nothing is ended, when keep is not
// one of the account's sessions any more.
//
// Like EndAll, it names no org.
func (s Store) EndOthers(ctx context.Context, tx *sql.Tx, userID, keep uuid.UUID) (held bool, err error) {
	var id uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT id FROM sessions WHERE id = $1 AND user_id = $2 FOR UPDATE`, keep, userID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("find session: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND id <> $2`, userID, keep); err != nil {
		return false, fmt.Errorf("end other sessions: %w", err)
	}
	return true, nil
}

// EndAllHeld is EndAll for a request made by one session: held reports whether
// that session was still signed in. When it was not, the caller should roll
// back and not sign the person in again.
func (s Store) EndAllHeld(ctx context.Context, tx *sql.Tx, userID, sessionID uuid.UUID) (held bool, err error) {
	err = tx.QueryRowContext(ctx, `
		WITH ended AS (DELETE FROM sessions WHERE user_id = $1 RETURNING id)
		SELECT EXISTS (SELECT 1 FROM ended WHERE id = $2)`, userID, sessionID).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("end sessions: %w", err)
	}
	return held, nil
}

// Held locks the session inside tx and reports whether it is still signed in at
// now. Until tx ends, nothing can end it, so what tx writes was written by a
// session that was live. Lock the user's row first where EndOthers may run.
func (s Store) Held(ctx context.Context, tx *sql.Tx, userID, sessionID uuid.UUID, now time.Time) (bool, error) {
	var id uuid.UUID
	err := tx.QueryRowContext(ctx,
		`SELECT id FROM sessions WHERE id = $1 AND user_id = $2 AND expires_at > $3 FOR SHARE`, sessionID, userID, now).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check session: %w", err)
	}
	return true, nil
}
