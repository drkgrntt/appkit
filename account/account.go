// Package account is what a person does about their own login: a forgotten
// password, a new email address and signing out everywhere.
//
// It expects a users table with id, email, password_hash, updated_at and
//
//	reset_token_hash text, reset_expires_at timestamptz,
//	new_email text, email_token_hash text, email_expires_at timestamptz
//
// with a unique index on lower(email), and a trigger that sets those five to
// NULL whenever password_hash or email changes, so that no link outlives either,
// however the change was made. Testing an app's migration for that is the app's.
//
// A link carries its token after a #, which a browser never sends to a server,
// so it stays out of access logs and Referer headers. A script moves it into a
// form, and only the POST of that form uses it. Only its hash is stored.
// Confirming a new address also needs a session for the account that asked.
//
// The app lists the paths Public names as reachable without a session (the
// confirm routes look for one themselves, with SignedIn), and puts
// its own same-origin check in front of every write.
package account

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/mail"
	"github.com/drkgrntt/appkit/password"
	"github.com/drkgrntt/appkit/session"
)

// The routes Mount adds.
const (
	ForgotPath  = "/forgot-password"
	ResetPath   = "/reset-password"
	ConfirmPath = "/confirm-email"
	ScriptPath  = "/account-link.js"
	// EmailPath and SignOutPath need a session.
	EmailPath   = "/account/email"
	SignOutPath = "/settings/sign-out-everywhere"
)

// Lifetime is how long a link in an email works.
const Lifetime = time.Hour

const (
	maxEmail    = 254
	maxToken    = 100
	sendTimeout = 30 * time.Second
)

// Public reports whether a path is one of Mount's that a signed-out person uses.
func Public(path string) bool {
	return path == ForgotPath || path == ResetPath || path == ConfirmPath || path == ScriptPath
}

// Script moves the token from a link into the page's form.
//
//go:embed link.js
var Script string

// Config is what Mount needs from an app.
type Config struct {
	DB *sql.DB
	// Mail sends the links. nil turns off everything that needs email.
	Mail mail.Sender
	Now  func() time.Time
	// BaseURL is the app's configured address. Links are built from it alone,
	// never from anything in a request.
	BaseURL string
	// App is the app's name: the sender's name and part of each subject.
	App string
	// Blocked are shared accounts, such as a demo login, that may use none of
	// this.
	Blocked []uuid.UUID
	// EndSessions signs an account out everywhere, inside a transaction.
	EndSessions password.Hook
	// OnReset runs in the transaction of a forgotten password being reset. It
	// must end the account's sessions, and may do more, such as revoke its API
	// tokens.
	OnReset password.Hook
	// ResetNote tells the person, after a reset, anything else they should know,
	// such as what became of their API tokens.
	ResetNote string
	// SignedIn is the user of the request's session on a public path, or
	// uuid.Nil when it has none.
	SignedIn func(*fiber.Ctx) (uuid.UUID, error)
	// Tasks runs the sending.
	Tasks *Tasks
	// UserID is the signed-in user.
	UserID func(*fiber.Ctx) uuid.UUID
	// ClearSession expires this browser's session cookie.
	ClearSession func(*fiber.Ctx)
	// Page writes body as a whole signed-out page.
	Page func(c *fiber.Ctx, title string, body templ.Component) error
	// AccountPage writes the app's account page again, with what happened to an
	// email change: errText for a refusal, or message.
	AccountPage func(c *fiber.Ctx, errText, message string) error
}

type handler struct {
	Config
	base string
}

// Mount adds the routes. It panics on an incomplete Config, which any run of the
// app catches.
func Mount(app fiber.Router, cfg Config) {
	h := handler{cfg, httpx.Origin(cfg.BaseURL)}
	if cfg.DB == nil || cfg.Now == nil || h.base == "" || cfg.App == "" || cfg.EndSessions == nil || cfg.OnReset == nil || cfg.SignedIn == nil ||
		cfg.Tasks == nil || cfg.UserID == nil || cfg.ClearSession == nil || cfg.Page == nil || cfg.AccountPage == nil {
		panic("account: incomplete config")
	}

	app.Post(SignOutPath, h.signOutEverywhere)

	// Without email no link can be made, so none of these exist.
	needMail := func(c *fiber.Ctx) error {
		if h.Mail == nil {
			return fiber.ErrNotFound
		}
		return c.Next()
	}
	app.Get(ScriptPath, func(c *fiber.Ctx) error {
		c.Set(fiber.HeaderContentType, "text/javascript; charset=utf-8")
		return c.SendString(Script)
	})

	forgotLimit := httpx.RateLimit(5, 15*time.Minute, cfg.Now)
	// Counted whether or not the address has an account.
	perEmail := httpx.NewLimiter(3, time.Hour, cfg.Now)
	app.Get(ForgotPath, needMail, func(c *fiber.Ctx) error {
		return h.Page(c, "Forgot password", forgotForm(""))
	})
	app.Post(ForgotPath, needMail, forgotLimit, func(c *fiber.Ctx) error {
		email := strings.TrimSpace(c.FormValue("email"))
		if !validEmail(email) {
			c.Status(fiber.StatusUnprocessableEntity)
			return h.Page(c, "Forgot password", forgotForm("Enter a valid email address."))
		}
		// The account is not looked up here, so the answer and the time it takes
		// are the same whether there is one or not.
		if perEmail.Allow(strings.ToLower(email)) {
			h.Tasks.run(func() { h.sendReset(email) })
		}
		return h.Page(c, "Check your email", notice("Check your email",
			"If that address has an account, a link to set a new password is on its way. It works for 1 hour.",
			"/login", "Back to log in"))
	})

	resetLimit := httpx.RateLimit(10, 5*time.Minute, cfg.Now)
	app.Get(ResetPath, needMail, func(c *fiber.Ctx) error {
		return h.Page(c, "New password", resetForm("", ""))
	})
	app.Post(ResetPath, needMail, resetLimit, h.reset)

	confirmLimit := httpx.RateLimit(10, 5*time.Minute, cfg.Now)
	app.Get(ConfirmPath, needMail, func(c *fiber.Ctx) error {
		id, err := h.SignedIn(c)
		if err != nil {
			return err
		}
		if id == uuid.Nil {
			return h.signInFirst(c)
		}
		return h.Page(c, "Confirm email", confirmForm(""))
	})
	app.Post(ConfirmPath, needMail, confirmLimit, h.confirm)

	// Guesses at the current password, and how much mail one account can send to
	// addresses it chooses.
	guesses := httpx.NewBudget(10, 10, time.Hour, cfg.Now)
	sends := httpx.NewLimiter(5, time.Hour, cfg.Now)
	app.Post(EmailPath, needMail, func(c *fiber.Ctx) error { return h.changeEmail(c, guesses, sends) })
}

func (h handler) blocked(id uuid.UUID) bool {
	for _, b := range h.Blocked {
		if b == id {
			return true
		}
	}
	return false
}

func validEmail(email string) bool {
	return len(email) <= maxEmail && !strings.ContainsFunc(email, unicode.IsControl) && password.CheckEmail(email) == nil
}

// send logs a failure without the message, which holds the link.
func (h handler) send(userID uuid.UUID, to, subject, text string) {
	// Each message gets its own time, so a slow one cannot use up the next's.
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	err := h.Mail.Send(ctx, mail.Message{To: to, FromName: h.App, Subject: subject, Text: text, NoTracking: true})
	if err != nil {
		slog.Error("send account email", "user", userID, "error", err)
	}
}

func (h handler) link(path, token string) string { return h.base + path + "#token=" + token }

func (h handler) sendReset(email string) {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	var (
		id             uuid.UUID
		stored, hashed string
	)
	err := h.DB.QueryRowContext(ctx, `SELECT id, email, password_hash FROM users WHERE lower(email) = lower($1)`, email).
		Scan(&id, &stored, &hashed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && h.blocked(id)) {
		return
	}
	if err != nil {
		slog.Error("find account for reset", "error", err)
		return
	}
	token, hash, err := session.NewToken()
	stale := false
	if err == nil {
		stale, err = h.update(ctx, `UPDATE users SET reset_token_hash = $4, reset_expires_at = $5
			WHERE id = $1 AND email = $2 AND password_hash = $3`, id, stored, hashed, hash, h.Now().Add(Lifetime))
	}
	if err != nil {
		slog.Error("store reset link", "user", id, "error", err)
		return
	}
	if stale {
		return
	}
	h.send(id, stored, "Set a new "+h.App+" password", fmt.Sprintf(
		"Someone asked to set a new password for your %s account.\n\n%s\n\n"+
			"The link works once, for 1 hour. If this wasn't you, ignore this email: nothing has changed.\n",
		h.App, h.link(ResetPath, token)))
}

// update runs a statement meant to change one row, and reports stale when the
// row no longer matched.
func (h handler) update(ctx context.Context, query string, args ...any) (stale bool, err error) {
	res, err := h.DB.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 0, err
}

const deadLink = "That link has expired or was already used."

func (h handler) reset(c *fiber.Ctx) error {
	ctx := c.UserContext()
	token, next := c.FormValue("token"), c.FormValue("new_password")
	dead := func() error {
		c.Status(fiber.StatusUnprocessableEntity)
		return h.Page(c, "New password", notice("Link not valid", deadLink, ForgotPath, "Send a new link"))
	}
	if token == "" || len(token) > maxToken {
		return dead()
	}
	// Looked up first, so that a made-up token costs no bcrypt work.
	var id uuid.UUID
	err := h.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE reset_token_hash = $1 AND reset_expires_at > $2`,
		session.Hash(token), h.Now()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && h.blocked(id)) {
		return dead()
	}
	if err != nil {
		return fmt.Errorf("find reset link: %w", err)
	}
	again := func(message string) error {
		c.Status(fiber.StatusUnprocessableEntity)
		return h.Page(c, "New password", resetForm(token, message))
	}
	if next != c.FormValue("confirm_password") {
		return again("The new passwords do not match.")
	}
	hashed, err := password.Hash(next)
	if msg, ok := apperr.Message(err); ok {
		return again(msg)
	}
	if err != nil {
		return err
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var email string
	// The one statement that uses the token up: of two requests, one finds it.
	err = tx.QueryRowContext(ctx, `
		UPDATE users SET password_hash = $3, reset_token_hash = NULL, reset_expires_at = NULL, updated_at = now()
		WHERE reset_token_hash = $1 AND reset_expires_at > $2 AND id = $4 RETURNING email`,
		session.Hash(token), h.Now(), hashed, id).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return dead()
	}
	if err != nil {
		return fmt.Errorf("reset password: %w", err)
	}
	if err := h.OnReset(ctx, tx, id); err != nil {
		return fmt.Errorf("after reset: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	h.Tasks.run(func() {
		h.send(id, email, "Your "+h.App+" password was changed", fmt.Sprintf(
			"The password for your %s account was just changed with a link sent to this address.\n\n%s\n\n"+
				"If this wasn't you, contact whoever runs the app.\n", h.App, h.ResetNote))
	})
	h.ClearSession(c)
	return h.Page(c, "Password changed", notice("Password changed",
		strings.TrimSpace("You are signed out everywhere, and any connected apps are disconnected. Log in with the new password. "+h.ResetNote), "/login", "Log in"))
}

func (h handler) changeEmail(c *fiber.Ctx, guesses *httpx.Budget, sends *httpx.Limiter) error {
	ctx, userID := c.UserContext(), h.UserID(c)
	if userID == uuid.Nil || h.blocked(userID) {
		return fiber.NewError(fiber.StatusForbidden, "This account's email can't be changed.")
	}
	refuse := func(message string) error {
		c.Status(fiber.StatusUnprocessableEntity)
		return h.AccountPage(c, message, "")
	}
	// Read before the password is checked: the link is stored only if neither of
	// these has changed by then.
	var old, hashed string
	if err := h.DB.QueryRowContext(ctx, `SELECT email, password_hash FROM users WHERE id = $1`, userID).
		Scan(&old, &hashed); err != nil {
		return fmt.Errorf("find user: %w", err)
	}
	key := userID.String()
	if !guesses.Take(key, key) {
		return fiber.NewError(fiber.StatusTooManyRequests, "Too many tries. Try again in an hour.")
	}
	err := password.Verify(ctx, h.DB, userID, c.FormValue("current_password"))
	if errors.Is(err, password.ErrWrongPassword) {
		return refuse("The current password is wrong.")
	}
	if err != nil {
		return err
	}
	guesses.Refund(key, key) // only a wrong password counts as a guess
	next := strings.TrimSpace(c.FormValue("new_email"))
	if !validEmail(next) {
		return refuse("Enter a valid email address.")
	}
	var taken bool
	if err := h.DB.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($2) AND id <> $1)`,
		userID, next).Scan(&taken); err != nil {
		return fmt.Errorf("check address: %w", err)
	}
	if strings.EqualFold(next, old) {
		return refuse("That is already your email.")
	}
	if !sends.Allow(key) {
		return fiber.NewError(fiber.StatusTooManyRequests, "Too many email changes. Try again in an hour.")
	}
	token, hash, err := session.NewToken()
	if err != nil {
		return err
	}
	// An address someone else has gets the same answer and no link, so this is
	// not a way to ask who has an account.
	var pending, pendingHash, expires any
	if !taken {
		pending, pendingHash, expires = next, hash, h.Now().Add(Lifetime)
	}
	stale, err := h.update(ctx, `UPDATE users SET new_email = $4, email_token_hash = $5, email_expires_at = $6
		WHERE id = $1 AND email = $2 AND password_hash = $3`, userID, old, hashed, pending, pendingHash, expires)
	if err != nil {
		return fmt.Errorf("store email change: %w", err)
	}
	if stale {
		return refuse("Your email or password changed just now. Try again.")
	}
	h.Tasks.run(func() {
		// The warning goes first: it matters more than the link.
		h.send(userID, old, "Email change requested for your "+h.App+" account", fmt.Sprintf(
			"Someone signed in to your %s account asked to change its email to %s.\n\n"+
				"Nothing changes until that address confirms. If this wasn't you, change your password now, which cancels it.\n",
			h.App, next))
		if !taken {
			h.send(userID, next, "Confirm your new "+h.App+" email", fmt.Sprintf(
				"Open this link to use this address for your %s account. You need to be logged in to that account.\n\n%s\n\n"+
					"The link works once, for 1 hour. If you didn't ask for this, ignore this email.\n",
				h.App, h.link(ConfirmPath, token)))
		}
	})
	return h.AccountPage(c, "", "Check "+next+" for a link. It works for 1 hour. Your email stays the same until you confirm.")
}

// signInFirst answers someone with no session on the confirm page. The token is
// neither used nor written back: they open the email's link again.
func (h handler) signInFirst(c *fiber.Ctx) error {
	return h.Page(c, "Confirm email", notice("Log in first",
		"Log in to your account, then open the link in the email again.", "/login", "Log in"))
}

func (h handler) confirm(c *fiber.Ctx) error {
	ctx := c.UserContext()
	userID, err := h.SignedIn(c)
	if err != nil {
		return err
	}
	if userID == uuid.Nil {
		c.Status(fiber.StatusUnauthorized)
		return h.signInFirst(c)
	}
	if h.blocked(userID) {
		return fiber.NewError(fiber.StatusForbidden, "This account's email can't be changed.")
	}
	token := c.FormValue("token")
	refuse := func(message string) error {
		c.Status(fiber.StatusUnprocessableEntity)
		return h.Page(c, "Confirm email", notice("Email not changed", message, "/account", "Go to your account"))
	}
	if token == "" || len(token) > maxToken {
		return refuse(deadLink)
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var (
		id        uuid.UUID
		old, next string
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, email, new_email FROM users
		WHERE email_token_hash = $1 AND email_expires_at > $2 FOR UPDATE`,
		session.Hash(token), h.Now()).Scan(&id, &old, &next)
	if errors.Is(err, sql.ErrNoRows) {
		return refuse(deadLink)
	}
	if err != nil {
		return fmt.Errorf("find email link: %w", err)
	}
	if id != userID {
		c.Status(fiber.StatusForbidden)
		return h.Page(c, "Confirm email", notice("Email not changed",
			"This link is for another account. Log out, log in to that one and open the link again.",
			"/account", "Go to your account"))
	}
	// The unique index on lower(email) is the check that the address is still
	// free. The trigger on users drops this link and any reset link.
	_, err = tx.ExecContext(ctx, `UPDATE users SET email = $2, updated_at = now() WHERE id = $1`, id, next)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return refuse("Another account uses that address now.")
	}
	if err != nil {
		return fmt.Errorf("change email: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	h.Tasks.run(func() {
		h.send(id, old, "Your "+h.App+" email was changed", fmt.Sprintf(
			"The email for your %s account is now %s.\n\nIf this wasn't you, contact whoever runs the app.\n", h.App, next))
	})
	return h.Page(c, "Email changed", notice("Email changed", "Log in with "+next+" from now on.", "/account", "Continue"))
}

func (h handler) signOutEverywhere(c *fiber.Ctx) error {
	ctx, userID := c.UserContext(), h.UserID(c)
	if userID == uuid.Nil || h.blocked(userID) {
		return fiber.NewError(fiber.StatusForbidden, "This account can't sign out everywhere.")
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// A reset or email link someone else asked for must not outlive this.
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET reset_token_hash = NULL, reset_expires_at = NULL,
			new_email = NULL, email_token_hash = NULL, email_expires_at = NULL
		WHERE id = $1`, userID); err != nil {
		return fmt.Errorf("drop pending links: %w", err)
	}
	if err := h.EndSessions(ctx, tx, userID); err != nil {
		return fmt.Errorf("end sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	h.ClearSession(c)
	return c.Redirect("/login", fiber.StatusSeeOther)
}
