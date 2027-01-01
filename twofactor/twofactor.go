// Package twofactor is an account's second sign-in step: a code from an
// authenticator app (package totp) or a single-use recovery code, and the short
// wait between a correct password and that code.
//
// It is per user and optional: an app that doesn't use it changes nothing. The
// app's migration makes three tables, beside users(id uuid):
//
//   - two_factor(user_id uuid primary key references users on delete cascade,
//     secret bytea not null, enabled_at timestamptz,
//     last_step bigint not null default 0, failures integer not null default 0,
//     failures_since timestamptz, day_failures integer not null default 0,
//     day_since timestamptz, setup_session uuid, created_at timestamptz not null)
//   - two_factor_recovery_codes(user_id uuid not null references two_factor
//     (user_id) on delete cascade, code_hash text not null,
//     primary key (user_id, code_hash))
//   - two_factor_pending(token_hash text primary key, user_id uuid not null
//     references users on delete cascade, attempts integer not null default 0,
//     expires_at timestamptz not null)
//
// The migration also needs a trigger on users.password_hash that deletes the
// user's two_factor_pending rows: a password that no longer works must not
// finish signing in. A password change leaves two_factor itself alone.
//
// What is the app's: the pages, the cookie that carries a pending token, asking
// for a code before anything sensitive, ending other sessions when it is turned
// on, and a way for the operator to turn it off (Disable) for someone who has
// lost both the phone and the codes.
//
// A secret is encrypted by the app's Sealer. Recovery codes and pending tokens
// are stored only as hashes.
package twofactor

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/session"
	"github.com/drkgrntt/appkit/totp"
)

const (
	// RecoveryCodes is how many a user gets.
	RecoveryCodes = 10
	// MaxFailures wrong authenticator codes in a FailureWindow, or
	// MaxDailyFailures in a DailyWindow, stop those codes for that user until the
	// window ends, wherever they come from. Recovery codes are too long to guess
	// and stay usable, so that someone else's guessing can't keep the owner out.
	MaxFailures      = 10
	FailureWindow    = time.Hour
	MaxDailyFailures = 30
	DailyWindow      = 24 * time.Hour
	// SetupLifetime is how long a secret waits to be confirmed.
	SetupLifetime = 15 * time.Minute
	// PendingLifetime is how long the code step may take after the password.
	PendingLifetime = 5 * time.Minute
	// PendingAttempts is how many codes one pending sign-in may try.
	PendingAttempts = 5
	// recoveryBytes makes 16 letters and digits: 80 bits.
	recoveryBytes = 10
)

var (
	// ErrWrongCode covers a wrong, old and already used code.
	ErrWrongCode = errors.New("twofactor: wrong code")
	// ErrTooManyTries means the user has reached a cap on authenticator codes.
	ErrTooManyTries = errors.New("twofactor: too many wrong codes")
	ErrNotEnabled   = errors.New("twofactor: not turned on")
	ErrEnabled      = errors.New("twofactor: already turned on")
	// ErrNoSetup means there is no secret waiting to be confirmed.
	ErrNoSetup = errors.New("twofactor: no setup in progress")
	// ErrNoPending means the token is unknown, used, expired or out of tries.
	ErrNoPending = errors.New("twofactor: no pending sign-in")
)

// Message is what to tell a person about an error from Check or Enable, and
// false for an error that isn't about their code.
func Message(err error) (string, bool) {
	switch {
	case errors.Is(err, ErrWrongCode):
		return "That code didn't work. A code works only once, so you may need to wait for the next one.", true
	case errors.Is(err, ErrTooManyTries):
		return "Too many wrong codes. Use a recovery code, or try again later.", true
	}
	return "", false
}

// Sealer encrypts a secret so that it opens only for the same user.
type Sealer interface {
	Seal(plain []byte, userID uuid.UUID) ([]byte, error)
	Open(sealed []byte, userID uuid.UUID) ([]byte, error)
}

// Options is what a Store needs from an app.
type Options struct {
	DB     *sql.DB
	Sealer Sealer
	// Issuer names the app in the authenticator app.
	Issuer string
	Now    func() time.Time // nil means time.Now
}

// Store reads and writes one app's two-factor records.
type Store struct{ o Options }

// New returns the Store for an app.
func New(o Options) *Store {
	if o.DB == nil || o.Sealer == nil || o.Issuer == "" {
		panic("twofactor: New needs a DB, a Sealer and an Issuer")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Store{o}
}

// Setup is a secret waiting to be confirmed. Both fields hold it, so they must
// never be logged or put in a link.
type Setup struct {
	Secret string // to type into an authenticator app
	URI    string // for its QR code
}

// Enabled reports whether the user must give a code.
func (s *Store) Enabled(ctx context.Context, userID uuid.UUID) (bool, error) {
	var on bool
	err := s.o.DB.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM two_factor WHERE user_id = $1 AND enabled_at IS NOT NULL)`, userID).Scan(&on)
	if err != nil {
		return false, fmt.Errorf("two factor: %w", err)
	}
	return on, nil
}

// Begin makes a new secret for the user to confirm with Enable, replacing any
// unconfirmed one. account names them in the authenticator app. Only the session
// sessionID can read or confirm it.
func (s *Store) Begin(ctx context.Context, userID, sessionID uuid.UUID, account string) (Setup, error) {
	if sessionID == uuid.Nil {
		return Setup{}, errors.New("twofactor: no session to set up in")
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return Setup{}, err
	}
	sealed, err := s.o.Sealer.Seal(secret, userID)
	if err != nil {
		return Setup{}, fmt.Errorf("seal secret: %w", err)
	}
	res, err := s.o.DB.ExecContext(ctx, `
		INSERT INTO two_factor (user_id, secret, created_at, setup_session) VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, created_at = EXCLUDED.created_at,
			setup_session = EXCLUDED.setup_session
		WHERE two_factor.enabled_at IS NULL`, userID, sealed, s.o.Now(), sessionID)
	if err != nil {
		return Setup{}, fmt.Errorf("begin two factor: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err == nil {
			err = ErrEnabled
		}
		return Setup{}, err
	}
	return s.setup(secret, account), nil
}

func (s *Store) setup(secret []byte, account string) Setup {
	return Setup{Secret: totp.Encode(secret), URI: totp.URI(secret, s.o.Issuer, account)}
}

// Setup reads the secret waiting to be confirmed, for the session that began
// it. Once it is on, or the setup
// is older than SetupLifetime, there is none: a secret is never shown again.
func (s *Store) Setup(ctx context.Context, userID, sessionID uuid.UUID, account string) (Setup, error) {
	var sealed []byte
	err := s.o.DB.QueryRowContext(ctx,
		`SELECT secret FROM two_factor
		WHERE user_id = $1 AND enabled_at IS NULL AND created_at > $2 AND setup_session = $3`,
		userID, s.o.Now().Add(-SetupLifetime), sessionID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return Setup{}, ErrNoSetup
	}
	if err != nil {
		return Setup{}, fmt.Errorf("read setup: %w", err)
	}
	secret, err := s.o.Sealer.Open(sealed, userID)
	if err != nil {
		return Setup{}, fmt.Errorf("open secret: %w", err)
	}
	return s.setup(secret, account), nil
}

// Enable turns it on with a code from the new secret and returns the recovery
// codes, which can't be read again. hook runs in the same transaction, to end
// the user's other sessions; if it fails, nothing changes.
//
// The user's row is locked first, so a session being made at the same moment is
// either seen by hook or made after this commits.
func (s *Store) Enable(ctx context.Context, userID, sessionID uuid.UUID, code string, hook func(context.Context, *sql.Tx) error) ([]string, error) {
	if hook == nil {
		return nil, errors.New("twofactor: no hook to end sessions")
	}
	tx, err := s.o.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var id uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&id); err != nil {
		return nil, fmt.Errorf("lock user: %w", err)
	}
	var sealed []byte
	err = tx.QueryRowContext(ctx,
		`SELECT secret FROM two_factor
		WHERE user_id = $1 AND enabled_at IS NULL AND created_at > $2 AND setup_session = $3 FOR UPDATE`,
		userID, s.o.Now().Add(-SetupLifetime), sessionID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSetup
	}
	if err != nil {
		return nil, fmt.Errorf("read setup: %w", err)
	}
	secret, err := s.o.Sealer.Open(sealed, userID)
	if err != nil {
		return nil, fmt.Errorf("open secret: %w", err)
	}
	step, ok := totp.Match(secret, compact(code), s.o.Now(), 0)
	if !ok {
		return nil, ErrWrongCode
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE two_factor SET enabled_at = $2, last_step = $3, setup_session = NULL,
			failures = 0, failures_since = NULL, day_failures = 0, day_since = NULL WHERE user_id = $1`,
		userID, s.o.Now(), step); err != nil {
		return nil, fmt.Errorf("enable two factor: %w", err)
	}
	codes, err := replaceCodes(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	if err := s.EndPending(ctx, tx, userID); err != nil {
		return nil, err
	}
	if err := hook(ctx, tx); err != nil {
		return nil, err
	}
	return codes, tx.Commit()
}

// Check accepts a current code, or a recovery code, which it uses up. Every
// check of a user's authenticator codes counts against the same caps, so ask
// through this one method wherever a code is needed. Wrong recovery codes don't
// count: limit how often they can be tried if that matters.
func (s *Store) Check(ctx context.Context, userID uuid.UUID, code string) error {
	tx, err := s.o.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var (
		sealed        []byte
		last          int64
		hour, day     int
		hourAt, dayAt sql.NullTime
	)
	// The lock makes checks of one user take turns, so a burst can't pass a cap
	// or use one code twice.
	err = tx.QueryRowContext(ctx, `
		SELECT secret, last_step, failures, failures_since, day_failures, day_since FROM two_factor
		WHERE user_id = $1 AND enabled_at IS NOT NULL FOR UPDATE`, userID).
		Scan(&sealed, &last, &hour, &hourAt, &day, &dayAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotEnabled
	}
	if err != nil {
		return fmt.Errorf("read two factor: %w", err)
	}

	code = compact(code)
	if len(code) != 6 {
		res, err := tx.ExecContext(ctx, `DELETE FROM two_factor_recovery_codes WHERE user_id = $1 AND code_hash = $2`,
			userID, session.Hash(code))
		if err != nil {
			return fmt.Errorf("use recovery code: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			if err == nil {
				err = ErrWrongCode
			}
			return err
		}
		return tx.Commit()
	}

	now := s.o.Now()
	if !hourAt.Valid || now.Sub(hourAt.Time) >= FailureWindow {
		hour, hourAt = 0, sql.NullTime{Time: now, Valid: true}
	}
	if !dayAt.Valid || now.Sub(dayAt.Time) >= DailyWindow {
		day, dayAt = 0, sql.NullTime{Time: now, Valid: true}
	}
	if hour >= MaxFailures || day >= MaxDailyFailures {
		return ErrTooManyTries
	}
	secret, err := s.o.Sealer.Open(sealed, userID)
	if err != nil {
		return fmt.Errorf("open secret: %w", err)
	}
	step, good := totp.Match(secret, code, now, last)
	if good {
		// A right code forgives the hour's mistakes. The day's stand.
		last, hour = step, 0
	} else {
		hour, day = hour+1, day+1
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE two_factor SET last_step = $2, failures = $3, failures_since = $4, day_failures = $5, day_since = $6
		WHERE user_id = $1`, userID, last, hour, hourAt, day, dayAt); err != nil {
		return fmt.Errorf("record check: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !good {
		return ErrWrongCode
	}
	return nil
}

// Disable turns it off and drops the secret, the recovery codes and any pending
// sign-in. It asks for nothing: check a password and a code first, unless this
// is the operator. was reports whether it was on.
func (s *Store) Disable(ctx context.Context, userID uuid.UUID) (was bool, err error) {
	tx, err := s.o.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	err = tx.QueryRowContext(ctx, `DELETE FROM two_factor WHERE user_id = $1 RETURNING enabled_at IS NOT NULL`, userID).Scan(&was)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("disable two factor: %w", err)
	}
	if err := s.EndPending(ctx, tx, userID); err != nil {
		return false, err
	}
	return was, tx.Commit()
}

// NewRecoveryCodes replaces every recovery code. Check a password and a code
// first.
func (s *Store) NewRecoveryCodes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	tx, err := s.o.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var id uuid.UUID
	err = tx.QueryRowContext(ctx,
		`SELECT user_id FROM two_factor WHERE user_id = $1 AND enabled_at IS NOT NULL FOR UPDATE`, userID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotEnabled
	}
	if err != nil {
		return nil, fmt.Errorf("read two factor: %w", err)
	}
	codes, err := replaceCodes(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	return codes, tx.Commit()
}

// Remaining is how many recovery codes are unused.
func (s *Store) Remaining(ctx context.Context, userID uuid.UUID) (int, error) {
	var n int
	err := s.o.DB.QueryRowContext(ctx, `SELECT count(*) FROM two_factor_recovery_codes WHERE user_id = $1`, userID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count recovery codes: %w", err)
	}
	return n, nil
}

// compact drops what people type around a code: spaces, dashes and capitals.
func compact(code string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
}

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func replaceCodes(ctx context.Context, tx *sql.Tx, userID uuid.UUID) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM two_factor_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return nil, fmt.Errorf("drop recovery codes: %w", err)
	}
	codes := make([]string, RecoveryCodes)
	for i := range codes {
		b := make([]byte, recoveryBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c := strings.ToLower(recoveryEncoding.EncodeToString(b))
		codes[i] = c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
		if _, err := tx.ExecContext(ctx, `INSERT INTO two_factor_recovery_codes (user_id, code_hash) VALUES ($1, $2)`,
			userID, session.Hash(c)); err != nil {
			return nil, fmt.Errorf("store recovery code: %w", err)
		}
	}
	return codes, nil
}

// Start records that the user's password was right and returns a token for the
// code step. The token is not a session: all it can do is be used here.
func (s *Store) Start(ctx context.Context, userID uuid.UUID) (string, error) {
	token, hash, err := session.NewToken()
	if err != nil {
		return "", err
	}
	now := s.o.Now()
	if _, err := s.o.DB.ExecContext(ctx, `DELETE FROM two_factor_pending WHERE user_id = $1 AND expires_at <= $2`, userID, now); err != nil {
		return "", fmt.Errorf("drop pending sign-ins: %w", err)
	}
	if _, err := s.o.DB.ExecContext(ctx,
		`INSERT INTO two_factor_pending (token_hash, user_id, expires_at) VALUES ($1, $2, $3)`,
		hash, userID, now.Add(PendingLifetime)); err != nil {
		return "", fmt.Errorf("start sign-in: %w", err)
	}
	return token, nil
}

func (s *Store) pending(ctx context.Context, query string, args ...any) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.o.DB.QueryRowContext(ctx, query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrNoPending
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("pending sign-in: %w", err)
	}
	return id, nil
}

// Pending is the user a token is waiting on, to show the code page. It uses up
// no attempt.
func (s *Store) Pending(ctx context.Context, token string) (uuid.UUID, error) {
	return s.pending(ctx,
		`SELECT user_id FROM two_factor_pending WHERE token_hash = $1 AND expires_at > $2 AND attempts < $3`,
		session.Hash(token), s.o.Now(), PendingAttempts)
}

// Attempt counts a try before the code is checked and returns the user. Check
// the code, and then Finish.
func (s *Store) Attempt(ctx context.Context, token string) (uuid.UUID, error) {
	return s.pending(ctx, `UPDATE two_factor_pending SET attempts = attempts + 1
		WHERE token_hash = $1 AND expires_at > $2 AND attempts < $3 RETURNING user_id`,
		session.Hash(token), s.o.Now(), PendingAttempts)
}

// Finish uses the token up. Of two requests, one gets the user: make a session
// only after it does.
func (s *Store) Finish(ctx context.Context, token string) (uuid.UUID, error) {
	return s.pending(ctx, `DELETE FROM two_factor_pending WHERE token_hash = $1 AND expires_at > $2 RETURNING user_id`,
		session.Hash(token), s.o.Now())
}

// EndPending drops the user's pending sign-ins, in the caller's transaction.
func (s *Store) EndPending(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM two_factor_pending WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("end pending sign-ins: %w", err)
	}
	return nil
}
