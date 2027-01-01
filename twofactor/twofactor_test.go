package twofactor_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base32"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/totp"
	"github.com/drkgrntt/appkit/twofactor"
)

// What the package comment asks of an app's tables.
const schema = `
CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid());
CREATE TABLE two_factor (
	user_id uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
	secret bytea NOT NULL, enabled_at timestamptz, last_step bigint NOT NULL DEFAULT 0,
	failures integer NOT NULL DEFAULT 0, failures_since timestamptz,
	day_failures integer NOT NULL DEFAULT 0, day_since timestamptz, setup_session uuid, created_at timestamptz NOT NULL);
CREATE TABLE two_factor_recovery_codes (
	user_id uuid NOT NULL REFERENCES two_factor (user_id) ON DELETE CASCADE,
	code_hash text NOT NULL, PRIMARY KEY (user_id, code_hash));
CREATE TABLE two_factor_pending (
	token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	attempts integer NOT NULL DEFAULT 0, expires_at timestamptz NOT NULL);`

// bound is a stand-in for the app's encryption: it opens only for the user it
// was sealed for.
type bound struct{}

func (bound) Seal(plain []byte, user uuid.UUID) ([]byte, error) {
	out := append([]byte{}, user[:]...)
	for _, b := range plain {
		out = append(out, b^0x5a)
	}
	return out, nil
}

func (bound) Open(sealed []byte, user uuid.UUID) ([]byte, error) {
	if !bytes.HasPrefix(sealed, user[:]) {
		return nil, errors.New("another user's")
	}
	out := []byte{}
	for _, b := range sealed[len(user):] {
		out = append(out, b^0x5a)
	}
	return out, nil
}

var ctx = context.Background()

// sess is the session that does the setting up.
var sess = uuid.MustParse("11111111-1111-4111-8111-111111111111")

type world struct {
	t     *testing.T
	db    *sql.DB
	store *twofactor.Store
	mu    sync.Mutex
	now   time.Time
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, db: pgtest.Open(t, schema), now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	w.store = twofactor.New(twofactor.Options{DB: w.db, Sealer: bound{}, Issuer: "app", Now: w.clock})
	return w
}

func (w *world) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *world) later(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

func (w *world) user() (id uuid.UUID) {
	w.t.Helper()
	if err := w.db.QueryRow(`INSERT INTO users DEFAULT VALUES RETURNING id`).Scan(&id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

func secretOf(t *testing.T, s twofactor.Setup) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (w *world) code(secret []byte) string { return totp.Code(secret, totp.Step(w.clock())) }

func nothing(context.Context, *sql.Tx) error { return nil }

// enrol turns it on and moves past the code used to do so.
func (w *world) enrol(user uuid.UUID) (secret []byte, recovery []string) {
	w.t.Helper()
	setup, err := w.store.Begin(ctx, user, sess, "a@example.test")
	if err != nil {
		w.t.Fatal(err)
	}
	secret = secretOf(w.t, setup)
	recovery, err = w.store.Enable(ctx, user, sess, w.code(secret), nothing)
	if err != nil {
		w.t.Fatal(err)
	}
	w.later(time.Minute * 2)
	return secret, recovery
}

func (w *world) enabled(user uuid.UUID) bool {
	w.t.Helper()
	on, err := w.store.Enabled(ctx, user)
	if err != nil {
		w.t.Fatal(err)
	}
	return on
}

func want(t *testing.T, got, want error, what string) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

func TestNothingWorksBeforeItIsOn(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	want(t, w.store.Check(ctx, user, "000000"), twofactor.ErrNotEnabled, "never set up")
	_, err := w.store.Enable(ctx, user, sess, "000000", nothing)
	want(t, err, twofactor.ErrNoSetup, "enable with no setup")

	setup, err := w.store.Begin(ctx, user, sess, "a@example.test")
	if err != nil {
		t.Fatal(err)
	}
	secret := secretOf(t, setup)
	if w.enabled(user) {
		t.Error("on before it was confirmed")
	}
	want(t, w.store.Check(ctx, user, w.code(secret)), twofactor.ErrNotEnabled, "unconfirmed")
	_, err = w.store.Enable(ctx, user, sess, "000000x", nothing)
	want(t, err, twofactor.ErrWrongCode, "a wrong code")
	boom := errors.New("boom")
	_, err = w.store.Enable(ctx, user, sess, w.code(secret), func(context.Context, *sql.Tx) error { return boom })
	want(t, err, boom, "a failing hook")
	if w.enabled(user) {
		t.Error("on although the hook failed")
	}
	w.later(twofactor.SetupLifetime)
	_, err = w.store.Enable(ctx, user, sess, w.code(secret), nothing)
	want(t, err, twofactor.ErrNoSetup, "a setup left too long")
	_, err = w.store.Setup(ctx, user, sess, "a@example.test")
	want(t, err, twofactor.ErrNoSetup, "reading a setup left too long")
}

func TestASecretIsShownOnlyBeforeItIsOn(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	w.enrol(user)
	_, err := w.store.Setup(ctx, user, sess, "a@example.test")
	want(t, err, twofactor.ErrNoSetup, "reading the secret after")
	_, err = w.store.Begin(ctx, user, sess, "a@example.test")
	want(t, err, twofactor.ErrEnabled, "starting again while on")
}

func TestSecretAndRecoveryCodesAreNotStoredPlain(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	secret, recovery := w.enrol(user)
	var stored []byte
	var hashes string
	if err := w.db.QueryRow(`SELECT secret FROM two_factor`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if err := w.db.QueryRow(`SELECT string_agg(code_hash, ' ') FROM two_factor_recovery_codes`).Scan(&hashes); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, secret) {
		t.Error("the secret is stored as it is")
	}
	for _, c := range recovery {
		if strings.Contains(hashes, c) || strings.Contains(hashes, strings.ReplaceAll(c, "-", "")) {
			t.Error("a recovery code is stored as it is")
		}
	}
}

func TestACodeWorksOnce(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	secret, _ := w.enrol(user)
	code := w.code(secret)
	if err := w.store.Check(ctx, user, code); err != nil {
		t.Fatal(err)
	}
	want(t, w.store.Check(ctx, user, code), twofactor.ErrWrongCode, "the same code again")
	want(t, w.store.Check(ctx, user, totp.Code(secret, totp.Step(w.clock())-1)), twofactor.ErrWrongCode, "an older one")
	w.later(totp.Period)
	if err := w.store.Check(ctx, user, " "+w.code(secret)[:3]+" "+w.code(secret)[3:]); err != nil {
		t.Errorf("the next code, typed with spaces: %v", err)
	}
}

func TestRecoveryCodes(t *testing.T) {
	w := newWorld(t)
	user, other := w.user(), w.user()
	_, codes := w.enrol(user)
	w.enrol(other)
	if len(codes) != twofactor.RecoveryCodes {
		t.Fatalf("%d codes", len(codes))
	}
	want(t, w.store.Check(ctx, other, codes[0]), twofactor.ErrWrongCode, "another user's code")
	typed := " " + strings.ToUpper(strings.ReplaceAll(codes[0], "-", " ")) + " "
	if err := w.store.Check(ctx, user, typed); err != nil {
		t.Fatal(err)
	}
	want(t, w.store.Check(ctx, user, codes[0]), twofactor.ErrWrongCode, "a used code")
	if n, err := w.store.Remaining(ctx, user); err != nil || n != twofactor.RecoveryCodes-1 {
		t.Errorf("%d left, %v", n, err)
	}
	fresh, err := w.store.NewRecoveryCodes(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	want(t, w.store.Check(ctx, user, codes[1]), twofactor.ErrWrongCode, "a replaced code")
	if err := w.store.Check(ctx, user, fresh[0]); err != nil {
		t.Error(err)
	}
	_, err = w.store.NewRecoveryCodes(ctx, w.user())
	want(t, err, twofactor.ErrNotEnabled, "codes for someone without it")
}

// wrong has an authenticator code's shape and matches none.
const wrong = "abcdef"

func TestWrongCodesAreCappedPerUser(t *testing.T) {
	w := newWorld(t)
	user, other := w.user(), w.user()
	secret, recovery := w.enrol(user)
	otherSecret, _ := w.enrol(other)
	for range twofactor.MaxFailures {
		want(t, w.store.Check(ctx, user, wrong), twofactor.ErrWrongCode, "a wrong code")
	}
	want(t, w.store.Check(ctx, user, w.code(secret)), twofactor.ErrTooManyTries, "the right code past the cap")
	if err := w.store.Check(ctx, other, w.code(otherSecret)); err != nil {
		t.Errorf("another user was capped: %v", err)
	}
	// The cap is for guessable codes. Someone else's guessing must not keep the
	// owner from a recovery code, nor does using one lift the cap.
	want(t, w.store.Check(ctx, user, "aaaa-aaaa-aaaa-aaaa"), twofactor.ErrWrongCode, "a wrong recovery code")
	if err := w.store.Check(ctx, user, recovery[0]); err != nil {
		t.Errorf("a recovery code past the cap: %v", err)
	}
	want(t, w.store.Check(ctx, user, w.code(secret)), twofactor.ErrTooManyTries, "an app code after that")
	w.later(twofactor.FailureWindow)
	if err := w.store.Check(ctx, user, w.code(secret)); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

func TestWrongRecoveryCodesDoNotCount(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	secret, _ := w.enrol(user)
	for range twofactor.MaxFailures + 1 {
		want(t, w.store.Check(ctx, user, "aaaa-aaaa-aaaa-aaaa"), twofactor.ErrWrongCode, "a wrong recovery code")
	}
	if err := w.store.Check(ctx, user, w.code(secret)); err != nil {
		t.Errorf("capped by recovery codes: %v", err)
	}
}

func TestWrongCodesAreCappedPerDay(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	secret, recovery := w.enrol(user)
	for i := range twofactor.MaxDailyFailures {
		if i%(twofactor.MaxFailures-1) == 0 {
			w.later(twofactor.FailureWindow)
			// A right code clears the hour's count, not the day's.
			if err := w.store.Check(ctx, user, w.code(secret)); err != nil {
				t.Fatal(i, err)
			}
		}
		want(t, w.store.Check(ctx, user, wrong), twofactor.ErrWrongCode, "a wrong code")
	}
	w.later(twofactor.FailureWindow)
	want(t, w.store.Check(ctx, user, w.code(secret)), twofactor.ErrTooManyTries, "past the day's cap")
	if err := w.store.Check(ctx, user, recovery[0]); err != nil {
		t.Errorf("a recovery code past the day's cap: %v", err)
	}
	w.later(twofactor.DailyWindow)
	if err := w.store.Check(ctx, user, w.code(secret)); err != nil {
		t.Errorf("the next day: %v", err)
	}
}

func TestConcurrentGuessesCannotPassTheCapOrReuseACode(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	secret, _ := w.enrol(user)
	run := func(n int, code string) (good, wrong int) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := w.store.Check(ctx, user, code)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					good++
				} else if errors.Is(err, twofactor.ErrWrongCode) {
					wrong++
				}
			}()
		}
		wg.Wait()
		return good, wrong
	}
	if good, _ := run(5, w.code(secret)); good != 1 {
		t.Errorf("one code was accepted %d times", good)
	}
	w.later(twofactor.FailureWindow)
	if _, wrong := run(25, wrong); wrong != twofactor.MaxFailures {
		t.Errorf("%d guesses were checked, want %d", wrong, twofactor.MaxFailures)
	}
}

func TestPendingSignIn(t *testing.T) {
	w := newWorld(t)
	user := w.user()
	w.enrol(user)

	none := func(token, what string) {
		t.Helper()
		_, err := w.store.Pending(ctx, token)
		want(t, err, twofactor.ErrNoPending, what)
		_, err = w.store.Attempt(ctx, token)
		want(t, err, twofactor.ErrNoPending, what)
		_, err = w.store.Finish(ctx, token)
		want(t, err, twofactor.ErrNoPending, what)
	}
	none("", "no token")
	none("made-up", "a made-up token")

	start := func() string {
		t.Helper()
		token, err := w.store.Start(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := start()
	w.later(twofactor.PendingLifetime)
	none(token, "expired")

	token = start()
	for range twofactor.PendingAttempts {
		if id, err := w.store.Attempt(ctx, token); err != nil || id != user {
			t.Fatal(id, err)
		}
	}
	_, err := w.store.Attempt(ctx, token)
	want(t, err, twofactor.ErrNoPending, "past its attempts")

	token = start()
	if id, err := w.store.Finish(ctx, token); err != nil || id != user {
		t.Fatal(id, err)
	}
	none(token, "used")

	token = start()
	tx, err := w.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.EndPending(ctx, tx, user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	none(token, "ended")

	token = start()
	if was, err := w.store.Disable(ctx, user); err != nil || !was {
		t.Fatal(was, err)
	}
	none(token, "turned off")
	if w.enabled(user) {
		t.Error("still on")
	}
	var codes int
	if err := w.db.QueryRow(`SELECT count(*) FROM two_factor_recovery_codes`).Scan(&codes); err != nil || codes != 0 {
		t.Error(codes, "recovery codes were left", err)
	}
	if was, err := w.store.Disable(ctx, user); err != nil || was {
		t.Error("turning off twice", was, err)
	}
}

func TestASetupBelongsToTheSessionThatStartedIt(t *testing.T) {
	w := newWorld(t)
	user, stranger := w.user(), uuid.New()
	setup, err := w.store.Begin(ctx, user, sess, "a@example.test")
	if err != nil {
		t.Fatal(err)
	}
	secret := secretOf(t, setup)
	_, err = w.store.Setup(ctx, user, stranger, "a@example.test")
	want(t, err, twofactor.ErrNoSetup, "reading it from another session")
	_, err = w.store.Enable(ctx, user, stranger, w.code(secret), nothing)
	want(t, err, twofactor.ErrNoSetup, "confirming it from another session")
	_, err = w.store.Begin(ctx, user, uuid.Nil, "a@example.test")
	if err == nil {
		t.Error("began with no session")
	}
	// The other session can start its own, which replaces the first.
	if _, err = w.store.Begin(ctx, user, stranger, "a@example.test"); err != nil {
		t.Fatal(err)
	}
	_, err = w.store.Enable(ctx, user, sess, w.code(secret), nothing)
	want(t, err, twofactor.ErrNoSetup, "confirming a replaced setup")
	if w.enabled(user) {
		t.Error("on")
	}
}
