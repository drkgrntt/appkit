// Package password keeps the passwords in an app's users table: hashing and
// length rules, signing in, the owner changing their own password and the
// operator resetting one.
//
// It reads and writes only users (id, email, password_hash, updated_at).
// Ending sessions and revoking tokens belong to the app, which passes a Hook
// that runs in the same transaction as the password write. Accounts that may
// not change their password, such as a shared demo login, are the app's to
// refuse before calling Change.
package password

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/drkgrntt/appkit/apperr"
)

const (
	// Min and Max bound a password's length in bytes.
	Min  = 8
	Max  = 72 // bcrypt ignores anything longer
	cost = 12
)

var (
	// ErrBadLogin covers both an unknown email and a wrong password.
	ErrBadLogin = errors.New("wrong email or password")
	// ErrWrongPassword means the current password given to Change is wrong.
	ErrWrongPassword = errors.New("the current password is wrong")
	// ErrNoUser means Reset found no account with that email.
	ErrNoUser = errors.New("no user with that email")
)

// Hook runs inside the transaction that writes a password. If it fails, the
// old password stays. Its error is returned as it is.
type Hook func(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error

// A nil Hook would leave old sessions signed in, so it is refused.
var errNoHook = errors.New("password: no hook to end sessions")

// dummyHash is compared when the email is unknown, so that a login takes as
// long as a wrong password does and doesn't reveal which emails exist.
var dummyHash = func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("no account has this password"), cost)
	if err != nil {
		panic(err)
	}
	return h
}()

// Authenticate returns the user's id, or ErrBadLogin.
func Authenticate(ctx context.Context, db *sql.DB, email, password string) (uuid.UUID, error) {
	var (
		id    uuid.UUID
		hash  []byte
		found = true
	)
	err := db.QueryRowContext(ctx,
		`SELECT id, password_hash FROM users WHERE lower(email) = lower($1)`,
		strings.TrimSpace(email)).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		found, hash = false, dummyHash
	} else if err != nil {
		return uuid.Nil, fmt.Errorf("find user: %w", err)
	}

	tooLong := len(password) > Max
	if tooLong {
		password = password[:Max]
	}
	match := bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
	if !found || !match || tooLong {
		return uuid.Nil, ErrBadLogin
	}
	return id, nil
}

// CheckEmail refuses anything but a bare email address.
func CheckEmail(email string) error {
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email {
		return apperr.Invalid("Enter a valid email address.")
	}
	return nil
}

// Hash checks the password's length and returns its bcrypt hash.
func Hash(password string) (string, error) {
	if len(password) < Min || len(password) > Max {
		return "", apperr.Invalid(fmt.Sprintf("Password must be %d to %d bytes.", Min, Max))
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(h), nil
}

// HashLogin checks the email and password of a new or reset account, and
// returns the email without surrounding space and the password's hash.
func HashLogin(email, password string) (string, string, error) {
	email = strings.TrimSpace(email)
	if err := CheckEmail(email); err != nil {
		return "", "", err
	}
	hash, err := Hash(password)
	if err != nil {
		return "", "", err
	}
	return email, hash, nil
}

// Change is a signed-in user changing their own password. It needs the current
// password, refuses a new one that is the same, and runs end in the same
// transaction: end must end every session of that account.
//
// checkEmail, if not nil, is given the account's stored email and may refuse
// the change. CheckEmail fits.
func Change(ctx context.Context, db *sql.DB, userID uuid.UUID, current, next string, checkEmail func(string) error, end Hook) error {
	if end == nil {
		return errNoHook
	}
	var (
		email string
		hash  []byte
	)
	err := db.QueryRowContext(ctx, `SELECT email, password_hash FROM users WHERE id = $1`, userID).Scan(&email, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrWrongPassword
	}
	if err != nil {
		return fmt.Errorf("find user: %w", err)
	}
	if len(current) > Max || bcrypt.CompareHashAndPassword(hash, []byte(current)) != nil {
		return ErrWrongPassword
	}
	if next == current {
		return apperr.Invalid("The new password must be different from the current one.")
	}
	if checkEmail != nil {
		if err := checkEmail(strings.TrimSpace(email)); err != nil {
			return err
		}
	}
	newHash, err := Hash(next)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, userID, newHash); err != nil {
		return fmt.Errorf("change password: %w", err)
	}
	if err := end(ctx, tx, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// Verify checks a signed-in user's current password, for changes that ask for it
// again. A wrong password or unknown user is ErrWrongPassword.
func Verify(ctx context.Context, db *sql.DB, userID uuid.UUID, current string) error {
	var hash []byte
	err := db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrWrongPassword
	}
	if err != nil {
		return fmt.Errorf("find user: %w", err)
	}
	if len(current) > Max || bcrypt.CompareHashAndPassword(hash, []byte(current)) != nil {
		return ErrWrongPassword
	}
	return nil
}

// Reset is the operator setting a new password for an existing account, found
// by email in any letter case. An email with no account is ErrNoUser. after
// runs in the same transaction; it must end the account's sessions and revoke
// whatever else the app revokes on a reset. op starts the text of a failed
// write, as in "update user".
func Reset(ctx context.Context, db *sql.DB, email, password, op string, after Hook) (uuid.UUID, error) {
	if after == nil {
		return uuid.Nil, errNoHook
	}
	email, hash, err := HashLogin(email, password)
	if err != nil {
		return uuid.Nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback()
	var id uuid.UUID
	err = tx.QueryRowContext(ctx,
		`UPDATE users SET password_hash = $2, updated_at = now() WHERE lower(email) = lower($1) RETURNING id`,
		email, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrNoUser
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("%s: %w", op, err)
	}
	if err := after(ctx, tx, id); err != nil {
		return uuid.Nil, err
	}
	return id, tx.Commit()
}
