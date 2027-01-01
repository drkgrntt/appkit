package usersessions_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/session"
	"github.com/drkgrntt/appkit/session/usersessions"
	"github.com/drkgrntt/appkit/sqllint"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
)

func open(t *testing.T) *sql.DB {
	return pgtest.Open(t,
		`CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid())`,
		`CREATE TABLE sessions (
			id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			token_hash text NOT NULL UNIQUE, previous_token_hash text, previous_valid_until timestamptz,
			rotated_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
			created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
	)
}

func newUser(t *testing.T, db *sql.DB) (id uuid.UUID) {
	t.Helper()
	if err := db.QueryRow(`INSERT INTO users DEFAULT VALUES RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// A row as the app's own code wrote it before the move, with a token it made.
func TestSessionsMadeByTheOldCodeStillWork(t *testing.T) {
	db := open(t)
	user := newUser(t, db)
	const current = "b2xkLWNvZGUtc2Vzc2lvbi1jdXJyZW50LXRva2VuISE"
	if _, err := db.Exec(`INSERT INTO sessions (user_id, token_hash, rotated_at, expires_at)
		VALUES ($1, 'd5c09e7b8f9b086dd1c5429ea5e06a0ef64bbaab5803cdb431a3967ce2e01281', $2, $3)`,
		user, now.Add(-48*time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	v, err := usersessions.Find(ctx, db, current, now)
	if err != nil || v.UserID != user || !v.NeedsRotation(current, now) {
		t.Fatalf("old session: %+v, %v", v, err)
	}
	fresh, ok, err := session.Rotate(ctx, db, v, now)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, token := range []string{current, fresh} {
		if _, err := usersessions.Find(ctx, db, token, now); err != nil {
			t.Error(err)
		}
	}
}

func TestSessions(t *testing.T) {
	db := open(t)
	user, other := newUser(t, db), newUser(t, db)
	create := func(u uuid.UUID, at time.Time) string {
		t.Helper()
		token, err := usersessions.Create(ctx, db, u, at)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	live := func(token string, at time.Time) bool {
		t.Helper()
		_, err := usersessions.Find(ctx, db, token, at)
		if err != nil && !errors.Is(err, session.ErrNoSession) {
			t.Fatal(err)
		}
		return err == nil
	}
	token := create(user, now)
	if !live(token, now) || live("", now) || live("forged", now) || live(token, now.Add(session.Lifetime)) {
		t.Fatal("lookup")
	}
	create(user, now.Add(-session.Lifetime))
	theirs := create(other, now)
	if n, err := usersessions.Prune(ctx, db, now); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := usersessions.EndAll(ctx, tx, user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if live(token, now) || !live(theirs, now) {
		t.Error("EndAll ended the wrong sessions")
	}
}

// sessions has no org here, so a row belongs to its user. Prune is everyone's.
func TestEverySQLStatementNamesTheUser(t *testing.T) {
	sqllint.Rules{
		Tables: []string{"sessions"},
		Column: "user_id",
		Exempt: []string{`DELETE FROM sessions WHERE expires_at <= $1`},
	}.Scan(t, 4, ".")
}
