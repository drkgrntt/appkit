package password_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/crypto/bcrypt"

	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/db"
	"github.com/drkgrntt/appkit/password"
	"github.com/drkgrntt/appkit/sqllint"
)

// Made by the apps' own code before it moved here: pipeline's checkLogin and
// job-tracker's hashPassword. Stored hashes like these must keep working.
var oldHashes = map[string]string{
	"old-code-password-pipeline": "$2a$12$wrNBa8BGvAGi86zXtEPnZuCwjwks4dFBhiX.iYhCMd34SY17q8GJ.",
	"old-code-password-jobs":     "$2a$12$d7kvfpfHMib6T2WtOzKYqunK7YGgR6Md2U83bcbGO.vMWYOWXs0pe",
}

func open(t *testing.T) *sql.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "postgres:17-alpine",
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": "test"},
			// The image restarts once during init, hence two occurrences.
			WaitingFor: wait.ForAll(
				wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
				wait.ForListeningPort("5432/tcp"),
			),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := ctr.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("pgx", db.Config{Host: host, Port: port.Port(), Database: "postgres", Username: "postgres", Password: "test"}.DSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	for _, q := range []string{
		`CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL,
			password_hash text NOT NULL, updated_at timestamptz NOT NULL DEFAULT '2000-01-01')`,
		`CREATE UNIQUE INDEX ON users (lower(email))`,
		`CREATE TABLE hooked (user_id uuid NOT NULL)`,
	} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return conn
}

func add(t *testing.T, conn *sql.DB, email, hash string) (id uuid.UUID) {
	t.Helper()
	if err := conn.QueryRow(`INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id`, email, hash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func stored(t *testing.T, conn *sql.DB, id uuid.UUID) (hash string) {
	t.Helper()
	if err := conn.QueryRow(`SELECT password_hash FROM users WHERE id = $1`, id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return hash
}

func hooks(t *testing.T, conn *sql.DB) (n int) {
	t.Helper()
	if err := conn.QueryRow(`SELECT count(*) FROM hooked`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// record writes through the transaction, so its row shows only after a commit.
func record(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO hooked VALUES ($1)`, id)
	return err
}

func wantInvalid(t *testing.T, err error, msg string) {
	t.Helper()
	if got, ok := apperr.Message(err); !ok || got != msg {
		t.Errorf("got %v, want the message %q", err, msg)
	}
}

const (
	lengthMsg = "Password must be 8 to 72 bytes."
	emailMsg  = "Enter a valid email address."
	sameMsg   = "The new password must be different from the current one."
)

func TestHashRules(t *testing.T) {
	for _, pw := range []string{"", "1234567", strings.Repeat("a", 73), strings.Repeat("é", 37)} {
		_, err := password.Hash(pw)
		wantInvalid(t, err, lengthMsg)
	}
	for _, pw := range []string{"12345678", strings.Repeat("a", 72), strings.Repeat("é", 4)} {
		h, err := password.Hash(pw)
		if err != nil {
			t.Fatal(err)
		}
		if c, err := bcrypt.Cost([]byte(h)); err != nil || c != 12 || bcrypt.CompareHashAndPassword([]byte(h), []byte(pw)) != nil {
			t.Errorf("hash of %q: cost %d, %v", pw, c, err)
		}
	}
	for _, email := range []string{"", "nope", "Name <a@b.co>", "<a@b.co>"} {
		// The email is checked before the password.
		_, _, err := password.HashLogin(email, "short")
		wantInvalid(t, err, emailMsg)
	}
	if email, _, err := password.HashLogin("  A@b.co\n", "long enough"); err != nil || email != "A@b.co" {
		t.Errorf("got %q, %v", email, err)
	}
}

func TestPasswords(t *testing.T) {
	ctx := context.Background()
	conn := open(t)

	for pw, hash := range oldHashes {
		email := pw + "@example.com"
		id := add(t, conn, email, hash)
		got, err := password.Authenticate(ctx, conn, " "+strings.ToUpper(email)+" ", pw)
		if err != nil || got != id {
			t.Errorf("an old hash no longer signs in: %v", err)
		}
	}

	long := strings.Repeat("a", 72)
	hash, err := password.Hash(long)
	if err != nil {
		t.Fatal(err)
	}
	add(t, conn, "me@b.co", hash)
	if _, err := password.Authenticate(ctx, conn, "me@b.co", long); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{
		{"me@b.co", "wrong password"},
		{"me@b.co", long + "x"}, // bcrypt alone would accept this
		{"nobody@b.co", long},
		{"nobody@b.co", "no account has this password"},
		{"", ""},
	} {
		got, err := password.Authenticate(ctx, conn, c[0], c[1])
		if got != uuid.Nil || !errors.Is(err, password.ErrBadLogin) || err.Error() != "wrong email or password" {
			t.Errorf("%q: got %v, %v", c[0], got, err)
		}
	}
}

// An unknown email must cost a bcrypt comparison, or timing names the accounts.
func TestUnknownEmailTakesAsLong(t *testing.T) {
	ctx := context.Background()
	conn := open(t)
	hash, err := password.Hash("a real password")
	if err != nil {
		t.Fatal(err)
	}
	add(t, conn, "me@b.co", hash)
	fastest := func(email string) time.Duration {
		best := time.Hour
		for range 3 {
			start := time.Now()
			if _, err := password.Authenticate(ctx, conn, email, "wrong password"); !errors.Is(err, password.ErrBadLogin) {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	known, unknown := fastest("me@b.co"), fastest("nobody@b.co")
	if unknown < known/2 {
		t.Errorf("unknown email answered in %v, a known one in %v", unknown, known)
	}
}

func TestChange(t *testing.T) {
	ctx := context.Background()
	conn := open(t)
	const old = "old-code-password-jobs"
	id := add(t, conn, "me@b.co", oldHashes[old])
	other := add(t, conn, "other@b.co", oldHashes[old])
	unchanged := func(when string) {
		t.Helper()
		if stored(t, conn, id) != oldHashes[old] || hooks(t, conn) != 0 {
			t.Errorf("%s: the password or the hook's work was saved", when)
		}
	}

	for _, current := range []string{"wrong password", "", old + strings.Repeat("a", 72)} {
		err := password.Change(ctx, conn, id, current, "a new password", nil, record)
		if !errors.Is(err, password.ErrWrongPassword) || err.Error() != "the current password is wrong" {
			t.Errorf("current %q: %v", current, err)
		}
	}
	if err := password.Change(ctx, conn, uuid.New(), old, "a new password", nil, record); !errors.Is(err, password.ErrWrongPassword) {
		t.Errorf("unknown user: %v", err)
	}
	wantInvalid(t, password.Change(ctx, conn, id, old, old, nil, record), sameMsg)
	wantInvalid(t, password.Change(ctx, conn, id, old, "short", nil, record), lengthMsg)
	unchanged("refused input")

	if err := password.Change(ctx, conn, id, old, "a new password", nil, nil); err == nil {
		t.Error("a change with no hook was accepted")
	}
	unchanged("no hook")

	boom := errors.New("boom")
	err := password.Change(ctx, conn, id, old, "a new password", nil, func(ctx context.Context, tx *sql.Tx, u uuid.UUID) error {
		if err := record(ctx, tx, u); err != nil {
			return err
		}
		return boom
	})
	if err != boom {
		t.Errorf("hook error: got %v", err)
	}
	unchanged("failed hook")

	if err := password.Change(ctx, conn, id, old, "a new password", password.CheckEmail, record); err != nil {
		t.Fatal(err)
	}
	var hooked uuid.UUID
	var at time.Time
	if err := conn.QueryRow(`SELECT user_id FROM hooked`).Scan(&hooked); err != nil || hooked != id || hooks(t, conn) != 1 {
		t.Errorf("hook ran for %v, %v", hooked, err)
	}
	if err := conn.QueryRow(`SELECT updated_at FROM users WHERE id = $1`, id).Scan(&at); err != nil || at.Year() == 2000 {
		t.Errorf("updated_at is %v, %v", at, err)
	}
	if _, err := password.Authenticate(ctx, conn, "me@b.co", "a new password"); err != nil {
		t.Error(err)
	}
	if _, err := password.Authenticate(ctx, conn, "me@b.co", old); !errors.Is(err, password.ErrBadLogin) {
		t.Errorf("the old password still works: %v", err)
	}
	if stored(t, conn, other) != oldHashes[old] {
		t.Error("another account changed")
	}
}

// bcrypt ignores everything past 72 bytes, so a longer current password would
// match without the length check.
func TestChangeOverlongCurrent(t *testing.T) {
	ctx := context.Background()
	conn := open(t)
	long := strings.Repeat("a", password.Max)
	hash, err := password.Hash(long)
	if err != nil {
		t.Fatal(err)
	}
	id := add(t, conn, "me@b.co", hash)
	if err := password.Change(ctx, conn, id, long+"x", "a new password", nil, record); !errors.Is(err, password.ErrWrongPassword) {
		t.Errorf("got %v", err)
	}
	if stored(t, conn, id) != hash {
		t.Error("the password changed")
	}
}

// Only an app that asks has the stored email checked.
func TestChangeStoredEmail(t *testing.T) {
	ctx := context.Background()
	conn := open(t)
	const old = "old-code-password-jobs"
	id := add(t, conn, "not an address", oldHashes[old])
	wantInvalid(t, password.Change(ctx, conn, id, old, "a new password", password.CheckEmail, record), emailMsg)
	if err := password.Change(ctx, conn, id, old, "a new password", nil, record); err != nil {
		t.Error(err)
	}
}

func TestReset(t *testing.T) {
	ctx := context.Background()
	conn := open(t)
	const old = "old-code-password-pipeline"
	id := add(t, conn, "Me@b.co", oldHashes[old])

	_, err := password.Reset(ctx, conn, "typo@b.co", "a new password", "update user", record)
	if !errors.Is(err, password.ErrNoUser) {
		t.Errorf("unknown email: %v", err)
	}
	_, err = password.Reset(ctx, conn, "nope", "a new password", "update user", record)
	wantInvalid(t, err, emailMsg)
	_, err = password.Reset(ctx, conn, "me@b.co", "short", "update user", record)
	wantInvalid(t, err, lengthMsg)
	if _, err := password.Reset(ctx, conn, "me@b.co", "a new password", "update user", nil); err == nil {
		t.Error("a reset with no hook was accepted")
	}
	boom := errors.New("boom")
	_, err = password.Reset(ctx, conn, "me@b.co", "a new password", "update user",
		func(ctx context.Context, tx *sql.Tx, u uuid.UUID) error {
			if err := record(ctx, tx, u); err != nil {
				return err
			}
			return boom
		})
	if err != boom {
		t.Errorf("hook error: got %v", err)
	}
	if stored(t, conn, id) != oldHashes[old] || hooks(t, conn) != 0 {
		t.Error("a refused reset saved something")
	}

	got, err := password.Reset(ctx, conn, " ME@b.co ", "a new password", "update user", record)
	if err != nil || got != id || hooks(t, conn) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := password.Authenticate(ctx, conn, "me@b.co", "a new password"); err != nil {
		t.Error(err)
	}
}

// users is not owned by an org, so this package must touch no table that is.
func TestNoOrgOwnedTables(t *testing.T) {
	sqllint.Rules{Tables: []string{
		"companies", "contacts", "leads", "reminders", "activities", "projects", "items", "comments",
		"clients", "invoices", "invoice_lines", "time_entries", "payments", "categories", "vendors",
		"recurring_rules", "expenses", "receipts", "recurring_runs", "trips", "mileage_rates",
		"other_income", "business_settings", "api_tokens", "sessions", "memberships", "orgs",
	}}.Scan(t, 0, ".")
}
