package orgsessions_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/session"
	"github.com/drkgrntt/appkit/session/orgsessions"
	"github.com/drkgrntt/appkit/sqllint"
)

var (
	errNotMember = errors.New("the app's own message")
	store        = orgsessions.New(errNotMember)
	ctx          = context.Background()
	now          = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
)

// The apps' own schema.
func open(t *testing.T) *sql.DB {
	return pgtest.Open(t,
		`CREATE TABLE orgs (id uuid PRIMARY KEY DEFAULT gen_random_uuid())`,
		`CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid())`,
		`CREATE TABLE memberships (user_id uuid NOT NULL, org_id uuid NOT NULL, UNIQUE (user_id, org_id))`,
		`CREATE TABLE sessions (
			id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
			org_id uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
			user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			token_hash text NOT NULL UNIQUE, previous_token_hash text, previous_valid_until timestamptz,
			rotated_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
			created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`,
	)
}

func newID(t *testing.T, db *sql.DB, table string) (id uuid.UUID) {
	t.Helper()
	q := map[string]string{"orgs": `INSERT INTO orgs DEFAULT VALUES RETURNING id`, "users": `INSERT INTO users DEFAULT VALUES RETURNING id`}[table]
	if err := db.QueryRow(q).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func join(t *testing.T, db *sql.DB, user, org uuid.UUID) {
	exec(t, db, `INSERT INTO memberships (user_id, org_id) VALUES ($1, $2)`, user, org)
}

func count(t *testing.T, db *sql.DB, user uuid.UUID) (n int) {
	t.Helper()
	if err := db.QueryRow(`SELECT count(*) FROM sessions WHERE user_id = $1`, user).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNewNeedsAnError(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a Store with no not-a-member error was accepted")
		}
	}()
	orgsessions.New(nil)
}

// A row as the apps' own code wrote it before the move, with a token it made.
func TestSessionsMadeByTheOldCodeStillWork(t *testing.T) {
	db := open(t)
	user, org := newID(t, db, "users"), newID(t, db, "orgs")
	join(t, db, user, org)
	const (
		current  = "b2xkLWNvZGUtc2Vzc2lvbi1jdXJyZW50LXRva2VuISE"
		previous = "b2xkLWNvZGUtc2Vzc2lvbi1wcmV2aW91cy10b2tlbiE"
	)
	exec(t, db, `INSERT INTO sessions (user_id, org_id, token_hash, previous_token_hash, previous_valid_until, rotated_at, expires_at)
		VALUES ($1, $2, 'd5c09e7b8f9b086dd1c5429ea5e06a0ef64bbaab5803cdb431a3967ce2e01281',
		'b9c7d7c5c60511c1e323a2fbdbef675ac2ba4ff8da6f416bb0a00e4387b1f4d9', $3, $4, $5)`,
		user, org, now.Add(time.Minute), now.Add(-48*time.Hour), now.Add(time.Hour))

	v, err := store.Find(ctx, db, current, now)
	if err != nil || v.UserID != user || v.OrgID != org {
		t.Fatalf("old session: %+v, %v", v, err)
	}
	if prev, err := store.Find(ctx, db, previous, now); err != nil || prev.ID != v.ID || prev.NeedsRotation(previous, now) {
		t.Errorf("old previous token: %v", err)
	}
	if !v.NeedsRotation(current, now) {
		t.Fatal("a two-day-old token should rotate")
	}
	if _, ok, err := session.Rotate(ctx, db, v.Session, now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := store.Find(ctx, db, current, now); err != nil {
		t.Errorf("the rotated-out token stopped at once: %v", err)
	}
}

func TestLifeOfASession(t *testing.T) {
	db := open(t)
	user, org := newID(t, db, "users"), newID(t, db, "orgs")

	if _, err := store.Create(ctx, db, user, org, now); err != errNotMember {
		t.Fatalf("session for a non-member: %v", err)
	}
	if count(t, db, user) != 0 {
		t.Fatal("a non-member's session was saved")
	}
	join(t, db, user, org)
	old, err := store.Create(ctx, db, user, org, now)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	var expires time.Time
	if err := db.QueryRow(`SELECT token_hash, expires_at FROM sessions`).Scan(&stored, &expires); err != nil {
		t.Fatal(err)
	}
	if stored != session.Hash(old) || !expires.Equal(now.Add(session.Lifetime)) {
		t.Errorf("stored %s until %v", stored, expires)
	}
	live := func(token string, at time.Time) bool {
		t.Helper()
		_, err := store.Find(ctx, db, token, at)
		if err != nil && !errors.Is(err, session.ErrNoSession) {
			t.Fatal(err)
		}
		return err == nil
	}
	if !live(old, now) || live("", now) || live("forged", now) || live(stored, now) || live(old, now.Add(session.Lifetime)) {
		t.Fatal("lookup")
	}

	v, err := store.Find(ctx, db, old, now)
	if err != nil {
		t.Fatal(err)
	}
	day := now.Add(session.RotateAfter)
	fresh, ok, err := session.Rotate(ctx, db, v.Session, day)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if token, ok, err := session.Rotate(ctx, db, v.Session, day); err != nil || ok || token != "" {
		t.Fatal("double rotation", ok, err)
	}
	if !live(fresh, day) || !live(old, day.Add(session.Overlap-time.Second)) || live(old, day.Add(session.Overlap)) {
		t.Fatal("overlap")
	}
	if !live(fresh, now.Add(session.Lifetime+time.Hour)) {
		t.Fatal("rotation should extend the session")
	}
	if err := session.Delete(ctx, db, ""); err != nil || !live(fresh, day) {
		t.Fatal("empty token", err)
	}
	if err := session.Delete(ctx, db, old); err != nil || live(fresh, day) {
		t.Fatal("logout with the previous token should end the session", err)
	}

	// Leaving the org ends the session's use.
	token, err := store.Create(ctx, db, user, org, now)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `DELETE FROM memberships WHERE user_id = $1`, user)
	if live(token, now) {
		t.Error("a session outlived the membership")
	}
}

func TestSwitch(t *testing.T) {
	db := open(t)
	user, other := newID(t, db, "users"), newID(t, db, "users")
	a, b, theirs := newID(t, db, "orgs"), newID(t, db, "orgs"), newID(t, db, "orgs")
	join(t, db, user, a)
	join(t, db, user, b)
	join(t, db, other, theirs)
	token, err := store.Create(ctx, db, user, a, now)
	if err != nil {
		t.Fatal(err)
	}
	v, err := store.Find(ctx, db, token, now)
	if err != nil {
		t.Fatal(err)
	}
	works := func(want uuid.UUID) {
		t.Helper()
		got, err := store.Find(ctx, db, token, now)
		if err != nil || got.OrgID != want {
			t.Errorf("in org %v, %v", got.OrgID, err)
		}
	}
	for name, c := range map[string][3]uuid.UUID{
		"not a member":           {v.ID, user, theirs},
		"someone else's session": {v.ID, other, theirs},
		"no such session":        {uuid.New(), user, b},
	} {
		if err := store.Switch(ctx, db, c[0], c[1], c[2]); err != errNotMember {
			t.Errorf("%s: %v", name, err)
		}
	}
	works(a)
	if err := store.Switch(ctx, db, v.ID, user, b); err != nil {
		t.Fatal(err)
	}
	works(b)
}

func TestEndAllAndPrune(t *testing.T) {
	db := open(t)
	user, other := newID(t, db, "users"), newID(t, db, "users")
	a, b := newID(t, db, "orgs"), newID(t, db, "orgs")
	for _, org := range []uuid.UUID{a, b} {
		join(t, db, user, org)
		join(t, db, other, org)
		for _, u := range []uuid.UUID{user, other} {
			for _, at := range []time.Time{now.Add(-session.Lifetime), now} {
				if _, err := store.Create(ctx, db, u, org, at); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if n, err := store.Prune(ctx, db, now); err != nil || n != 4 {
		t.Fatalf("pruned %d, %v", n, err)
	}

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EndAll(ctx, tx, user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil || count(t, db, user) != 2 {
		t.Fatal("EndAll ran outside the transaction", err)
	}
	if tx, err = db.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := store.EndAll(ctx, tx, user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if count(t, db, user) != 0 || count(t, db, other) != 2 {
		t.Errorf("left %d and %d", count(t, db, user), count(t, db, other))
	}
}

// A session that switches org while EndAll runs must not slip past it. The
// trigger stands in for the switch: after each delete statement, it moves what
// is left into the org just emptied.
func TestEndAllCannotBeEscapedBySwitchingOrg(t *testing.T) {
	db := open(t)
	user := newID(t, db, "users")
	for range 2 {
		org := newID(t, db, "orgs")
		join(t, db, user, org)
		if _, err := store.Create(ctx, db, user, org, now); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, db, `CREATE FUNCTION switch_away() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			UPDATE sessions SET org_id = g.org_id FROM (SELECT org_id FROM gone LIMIT 1) g;
			RETURN NULL;
		END $$`)
	exec(t, db, `CREATE TRIGGER switch_away AFTER DELETE ON sessions
		REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION switch_away()`)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EndAll(ctx, tx, user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, user); n != 0 {
		t.Errorf("%d sessions escaped", n)
	}
}

// Signing an account out, everywhere or everywhere else, names no org: it is
// about the account, and going org by org could miss a session that moved
// between statements.
var accountWide = []string{
	`DELETE FROM sessions WHERE user_id = $1`,
	`SELECT id FROM sessions WHERE id = $1 AND user_id = $2 FOR UPDATE`,
	`SELECT id FROM sessions WHERE id = $1 AND user_id = $2 AND expires_at > $3 FOR SHARE`,
	`DELETE FROM sessions WHERE user_id = $1 AND id <> $2`,
	`
		WITH ended AS (DELETE FROM sessions WHERE user_id = $1 RETURNING id)
		SELECT EXISTS (SELECT 1 FROM ended WHERE id = $2)`,
}

func TestEverySQLStatementFiltersByOrg(t *testing.T) {
	sqllint.Rules{Tables: []string{"sessions"}, Exempt: accountWide}.Scan(t, 5, ".")
}

// Turning on a second factor and changing a password both act for one session,
// which must still be signed in when they commit.
func TestEndOthersAndEndAllHeld(t *testing.T) {
	db := open(t)
	user, other, org := newID(t, db, "users"), newID(t, db, "users"), newID(t, db, "orgs")
	join(t, db, user, org)
	join(t, db, other, org)
	make := func(u uuid.UUID) uuid.UUID {
		t.Helper()
		token, err := store.Create(ctx, db, u, org, now)
		if err != nil {
			t.Fatal(err)
		}
		v, err := store.Find(ctx, db, token, now)
		if err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	inTx := func(f func(tx *sql.Tx) (bool, error)) bool {
		t.Helper()
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		held, err := f(tx)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return held
	}
	mine, _, theirs := make(user), make(user), make(other)

	held := func(session uuid.UUID, at time.Time) bool {
		return inTx(func(tx *sql.Tx) (bool, error) { return store.Held(ctx, tx, user, session, at) })
	}
	if !held(mine, now) || held(theirs, now) || held(uuid.New(), now) || held(mine, now.Add(session.Lifetime)) {
		t.Error("Held is for a live session of that account only")
	}

	if inTx(func(tx *sql.Tx) (bool, error) { return store.EndOthers(ctx, tx, user, theirs) }) {
		t.Error("another account's session counted as this one's")
	}
	if count(t, db, user) != 2 {
		t.Error("sessions were ended for a session that is not held")
	}
	if !inTx(func(tx *sql.Tx) (bool, error) { return store.EndOthers(ctx, tx, user, mine) }) || count(t, db, user) != 1 || count(t, db, other) != 1 {
		t.Error("EndOthers did not keep just the one", count(t, db, user), count(t, db, other))
	}
	if inTx(func(tx *sql.Tx) (bool, error) { return store.EndAllHeld(ctx, tx, user, theirs) }) || count(t, db, other) != 1 {
		t.Error("another account's session counted as held, or was ended")
	}
	mine = make(user)
	if !inTx(func(tx *sql.Tx) (bool, error) { return store.EndAllHeld(ctx, tx, user, mine) }) || count(t, db, user) != 0 {
		t.Error("EndAllHeld did not end them all")
	}
}
