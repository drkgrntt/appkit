package orgkeys_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apikey/orgkeys"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/orgctx"
	"github.com/drkgrntt/appkit/sqllint"
)

func TestEverySQLStatementFiltersByOrg(t *testing.T) {
	sqllint.Rules{Tables: []string{"api_tokens"}}.Scan(t, 7, ".")
}

func open(t *testing.T) *sql.DB {
	return pgtest.Open(t,
		`CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL)`,
		`CREATE TABLE memberships (user_id uuid NOT NULL, org_id uuid NOT NULL)`,
		`CREATE TABLE api_tokens (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), org_id uuid NOT NULL,
			name text NOT NULL, token_hash text NOT NULL UNIQUE, can_write boolean NOT NULL DEFAULT false,
			created_by_user_id uuid REFERENCES users (id) ON DELETE SET NULL, last_used_at timestamptz,
			revoked_at timestamptz, created_at timestamptz NOT NULL DEFAULT now())`,
	)
}

func member(t *testing.T, db *sql.DB, email string, org uuid.UUID) (id uuid.UUID) {
	t.Helper()
	if err := db.QueryRow(`INSERT INTO users (email) VALUES ($1) RETURNING id`, email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO memberships (user_id, org_id) VALUES ($1, $2)`, id, org); err != nil {
		t.Fatal(err)
	}
	return id
}

var keys = orgkeys.New("test_")

func TestTokensMadeByTheOldCodeStillWork(t *testing.T) {
	db := open(t)
	now := time.Now()
	for prefix, pair := range map[string][2]string{
		"pipeline_": {"pipeline_zzhXM3GPzmqrc8Wvd3EezRRcoXAjQm6LkzREm_ZIm98", "9319c71370d9c039f82b27232179e0c421f2c58dba2ce8e2023b8c7dcd00a4dd"},
		"desk_":     {"desk_9bmF0fHz4Rm74cVYFtwYUuJS48697TBEjjt7xlbpRBc", "bbbbea1a8c60ed56d2d25ff2341ae079198af92809a4f093cbff96d2f65fbcca"},
		"ledger_":   {"ledger_bqOnJSUlOmQCW4tJJr_TT2LVwZwsLDWCqckqowH6oLw", "cdcd0d542332d52756f131ae6225430ba00edaf5879a39178242f4284d685024"},
	} {
		org := uuid.New()
		if _, err := db.Exec(`INSERT INTO api_tokens (org_id, name, token_hash, can_write) VALUES ($1, 'old', $2, true)`, org, pair[1]); err != nil {
			t.Fatal(err)
		}
		tok, err := orgkeys.New(prefix).Authenticate(context.Background(), db, pair[0], now)
		if err != nil || tok.OrgID != org || !tok.CanWrite {
			t.Errorf("%s: %+v, %v", prefix, tok, err)
		}
	}
}

func TestTokensStayInTheirOrg(t *testing.T) {
	db := open(t)
	orgA, orgB := uuid.New(), uuid.New()
	maker := member(t, db, "a@example.com", orgA)
	a := orgctx.With(context.Background(), orgA)
	b := orgctx.With(context.Background(), orgB)
	now := time.Now().Truncate(time.Second)

	secret, err := keys.Create(a, db, " laptop ", true, maker)
	if err != nil {
		t.Fatal(err)
	}
	list, err := keys.List(a, db)
	if err != nil || len(list) != 1 || list[0].Name != "laptop" || list[0].CreatedBy != "a@example.com" {
		t.Fatalf("list: %+v, %v", list, err)
	}
	id := list[0].ID
	if got, err := keys.Get(a, db, id); err != nil || got.CreatedBy != "a@example.com" || got.OrgID != orgA {
		t.Errorf("get: %+v, %v", got, err)
	}

	if l, err := keys.List(b, db); err != nil || len(l) != 0 {
		t.Errorf("another org lists it: %v, %v", l, err)
	}
	if _, err := keys.Get(b, db, id); !errors.Is(err, apperr.ErrNotFound) {
		t.Errorf("another org gets it: %v", err)
	}
	if err := keys.Revoke(b, db, id, now); !errors.Is(err, apperr.ErrNotFound) {
		t.Errorf("another org revokes it: %v", err)
	}
	inTx(t, db, func(tx *sql.Tx) {
		if n, err := keys.RevokeCreatedBy(a, tx, orgB, maker); n != 0 || err != nil {
			t.Errorf("revoked %d in another org, %v", n, err)
		}
	})

	tok, err := keys.Authenticate(context.Background(), db, secret, now)
	if err != nil || tok.OrgID != orgA || tok.CreatorID.UUID != maker || tok.ActorID.UUID != maker {
		t.Fatalf("authenticate: %+v, %v", tok, err)
	}

	if err := keys.Revoke(a, db, id, now); err != nil {
		t.Fatal(err)
	}
	if err := keys.Revoke(a, db, id, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := keys.Get(a, db, id); got.RevokedAt == nil || !got.RevokedAt.Equal(now) {
		t.Errorf("revoked at %v, want the first time %v", got.RevokedAt, now)
	}
	if _, err := keys.Authenticate(context.Background(), db, secret, now); !errors.Is(err, apikey.ErrNoToken) {
		t.Errorf("a revoked token: %v", err)
	}
}

func inTx(t *testing.T, db *sql.DB, f func(*sql.Tx)) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	f(tx)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestMakersWhoLeft(t *testing.T) {
	db := open(t)
	org := uuid.New()
	maker := member(t, db, "gone@example.com", org)
	ctx := orgctx.With(context.Background(), org)
	mine, err := keys.CreateByUser(orgctx.WithUser(ctx, maker), db, "mine", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Create(ctx, db, "nobody's", false, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM memberships`); err != nil {
		t.Fatal(err)
	}
	tok, err := keys.Authenticate(context.Background(), db, mine, time.Now())
	if err != nil || tok.ActorID.Valid || tok.CreatorID.UUID != maker {
		t.Errorf("a former member: %+v, %v", tok, err)
	}
	inTx(t, db, func(tx *sql.Tx) {
		if n, err := keys.RevokeCreatedBy(ctx, tx, org, maker); n != 1 || err != nil {
			t.Errorf("revoked %d, %v", n, err)
		}
	})
	if _, err := keys.Authenticate(context.Background(), db, mine, time.Now()); !errors.Is(err, apikey.ErrNoToken) {
		t.Errorf("a revoked token: %v", err)
	}
}

func TestLastUsedIsWrittenSparingly(t *testing.T) {
	db := open(t)
	ctx := orgctx.With(context.Background(), uuid.New())
	secret, err := keys.Create(ctx, db, "t", false, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Truncate(time.Second)
	for _, step := range []struct{ at, want time.Duration }{
		{0, 0}, {apikey.TouchEvery - time.Second, 0}, {apikey.TouchEvery, apikey.TouchEvery},
	} {
		tok, err := keys.Authenticate(context.Background(), db, secret, start.Add(step.at))
		if err != nil || !tok.LastUsedAt.Equal(start.Add(step.want)) {
			t.Errorf("at %v: last used %v, %v", step.at, tok.LastUsedAt, err)
		}
	}
}

func TestFailsClosed(t *testing.T) {
	db := open(t)
	none := context.Background()
	id := uuid.New()
	_, create := keys.Create(none, db, "t", false, uuid.Nil)
	_, list := keys.List(none, db)
	_, get := keys.Get(none, db, id)
	for name, err := range map[string]error{"create": create, "list": list, "get": get, "revoke": keys.Revoke(none, db, id, time.Now())} {
		if !errors.Is(err, orgctx.ErrNoOrg) {
			t.Errorf("%s with no org: %v", name, err)
		}
	}
	org := orgctx.With(none, uuid.New())
	if _, err := keys.CreateByUser(org, db, "t", false); !errors.Is(err, orgctx.ErrNoUser) {
		t.Errorf("no user: %v", err)
	}
	// A bad name is reported before a missing user or org.
	if _, err := keys.CreateByUser(none, db, "", false); err == nil || !strings.Contains(err.Error(), "Enter a name") {
		t.Errorf("no name: %v", err)
	}
	secret, err := keys.Create(org, db, "t", false, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "test_", secret + "x", strings.TrimPrefix(secret, "test_")} {
		if _, err := keys.Authenticate(none, db, bad, time.Now()); !errors.Is(err, apikey.ErrNoToken) {
			t.Errorf("Authenticate(%q) = %v", bad, err)
		}
	}
	if _, err := orgkeys.New("other_").Authenticate(none, db, secret, time.Now()); !errors.Is(err, apikey.ErrNoToken) {
		t.Errorf("another app's prefix: %v", err)
	}
}
