package userkeys_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apikey/userkeys"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/orgctx"
	"github.com/drkgrntt/appkit/sqllint"
)

func TestEverySQLStatementFiltersByUser(t *testing.T) {
	sqllint.Rules{Tables: []string{"api_tokens"}, Column: "user_id"}.Scan(t, 7, ".")
}

const lifetime = 365 * 24 * time.Hour

var keys = userkeys.New("jobs_", lifetime)

func open(t *testing.T) *sql.DB {
	return pgtest.Open(t,
		`CREATE TABLE api_tokens (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL,
			name text NOT NULL, token_hash text NOT NULL UNIQUE, can_write boolean NOT NULL DEFAULT false,
			last_used_at timestamptz, revoked_at timestamptz, expires_at timestamptz,
			created_at timestamptz NOT NULL DEFAULT now())`,
	)
}

func TestTokensMadeByTheOldCodeStillWork(t *testing.T) {
	db := open(t)
	user := uuid.New()
	// No expiry, as for a token made before expiry existed.
	if _, err := db.Exec(`INSERT INTO api_tokens (user_id, name, token_hash) VALUES ($1, 'old', $2)`,
		user, "2beedf21a470d8c48ce3d38c556905358a3564feb5eb80c7beb8ef1eaa3c999a"); err != nil {
		t.Fatal(err)
	}
	tok, err := keys.Authenticate(context.Background(), db, "jobs_6r2WGL8d4tQ8Ibx9aP6SLHFJ8Em34yAr1hJM-TJiCus", time.Now().Add(10*lifetime))
	if err != nil || tok.UserID != user || tok.CanWrite {
		t.Errorf("%+v, %v", tok, err)
	}
}

func TestTokensStayTheirOwners(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()
	now := time.Now().Truncate(time.Second)

	secret, err := keys.Create(ctx, db, a, "mine", true, now)
	if err != nil {
		t.Fatal(err)
	}
	list, err := keys.List(ctx, db, a)
	if err != nil || len(list) != 1 || !list[0].ExpiresAt.Equal(now.Add(lifetime)) {
		t.Fatalf("list: %+v, %v", list, err)
	}
	id := list[0].ID
	if l, err := keys.List(ctx, db, b); err != nil || len(l) != 0 {
		t.Errorf("another user lists it: %v, %v", l, err)
	}
	if _, err := keys.Get(ctx, db, b, id); !errors.Is(err, apperr.ErrNotFound) {
		t.Errorf("another user gets it: %v", err)
	}
	if err := keys.Revoke(ctx, db, b, id, now); !errors.Is(err, apperr.ErrNotFound) {
		t.Errorf("another user revokes it: %v", err)
	}
	revokeAll := func(user uuid.UUID) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.RevokeAll(ctx, tx, user); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	revokeAll(b)
	if tok, err := keys.Authenticate(ctx, db, secret, now); err != nil || tok.UserID != a || tok.LastUsedAt == nil {
		t.Fatalf("authenticate: %+v, %v", tok, err)
	}

	if _, err := keys.Authenticate(ctx, db, secret, now.Add(lifetime-time.Second)); err != nil {
		t.Errorf("a second before expiry: %v", err)
	}
	if _, err := keys.Authenticate(ctx, db, secret, now.Add(lifetime)); !errors.Is(err, apikey.ErrNoToken) {
		t.Errorf("at expiry: %v", err)
	}
	if got, _ := keys.Get(ctx, db, a, id); got.Expired(now.Add(lifetime-time.Second)) || !got.Expired(now.Add(lifetime)) {
		t.Errorf("Expired disagrees with Authenticate: %v", got.ExpiresAt)
	}

	revokeAll(a)
	if _, err := keys.Authenticate(ctx, db, secret, now); !errors.Is(err, apikey.ErrNoToken) {
		t.Errorf("a revoked token: %v", err)
	}
}

func TestNoUserFailsClosed(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	id := uuid.New()
	_, create := keys.Create(ctx, db, uuid.Nil, "t", false, time.Now())
	_, list := keys.List(ctx, db, uuid.Nil)
	_, get := keys.Get(ctx, db, uuid.Nil, id)
	for name, err := range map[string]error{"create": create, "list": list, "get": get, "revoke": keys.Revoke(ctx, db, uuid.Nil, id, time.Now())} {
		if !errors.Is(err, orgctx.ErrNoUser) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
