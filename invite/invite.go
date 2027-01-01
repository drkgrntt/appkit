// Package invite is how an org's owner asks someone to join it by email.
//
// It expects the users table of package password, plus
//
//	orgs (id, name, member_limit integer NOT NULL DEFAULT 5)
//	memberships (user_id, org_id, role 'owner' or 'member'), one row per pair
//	invites (id uuid default, org_id, email, token_hash, invited_by_user_id,
//	         expires_at timestamptz, created_at timestamptz default now())
//
// with unique indexes on invites (org_id, lower(email)) and (token_hash).
// member_limit is the operator's to raise; members and unexpired invites both
// count against it.
//
// An app should also delete an org's pending invite when its address joins the
// org some other way or is removed from it, and the invites an owner sent when
// they are removed or stop being owner.
//
// Nothing here makes an org. Someone who accepts joins as a member.
//
// A link carries its token after a #, which a browser never sends to a server,
// and only a POST uses it. Only its hash is stored. The page's script is the
// one package account serves, so Mount account too.
//
// The app lists the path Public names as reachable without a session, and puts
// its own same-origin check in front of every write.
package invite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/drkgrntt/appkit/account"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/mail"
	"github.com/drkgrntt/appkit/password"
	"github.com/drkgrntt/appkit/session"
)

// The routes Mount adds. Revoking is a POST to CreatePath + "/:id/revoke".
const (
	AcceptPath = "/accept-invite"
	CreatePath = "/settings/invites"
)

// Lifetime is how long an invite works.
const Lifetime = 3 * 24 * time.Hour

const (
	maxEmail    = 254
	maxToken    = 100
	maxListed   = 500
	sendTimeout = 30 * time.Second

	deadLink = "That invite has expired, was revoked or was already used. Ask for a new one."
	notOwner = "Only an owner of this org can invite people."
)

// Public reports whether a path is one of Mount's that a signed-out person uses.
func Public(path string) bool { return path == AcceptPath }

// Config is what Mount needs from an app.
type Config struct {
	DB *sql.DB
	// Mail sends the invites. nil turns the whole feature off.
	Mail mail.Sender
	Now  func() time.Time
	// BaseURL is the app's configured address. Links are built from it alone.
	BaseURL string
	// App is the app's name: the sender's name and part of each subject.
	App string
	// BlockedUsers and BlockedOrgs, such as a demo login and its org, can
	// neither invite nor accept.
	BlockedUsers, BlockedOrgs []uuid.UUID
	// Tasks runs the sending.
	Tasks *account.Tasks
	// UserID and OrgID are the signed-in user and the org their session is in.
	UserID, OrgID func(*fiber.Ctx) uuid.UUID
	// Zone is the timezone dates are shown in. nil means UTC.
	Zone func(*fiber.Ctx) *time.Location
	// Page writes body as a whole signed-out page.
	Page func(c *fiber.Ctx, title string, body templ.Component) error
	// SettingsPage writes the app's settings page again, with what happened to
	// an invite: errText for a refusal, or message. It gets the invite section
	// from Invites.Section.
	SettingsPage func(c *fiber.Ctx, errText, message string) error
}

// Invites is a mounted feature.
type Invites struct {
	cfg  Config
	base string

	perOrg, perAddress *httpx.Limiter
	guesses            *httpx.Budget
}

// Mount adds the routes. It panics on an incomplete Config, which any run of the
// app catches.
func Mount(app fiber.Router, cfg Config) *Invites {
	base := httpx.Origin(cfg.BaseURL)
	if cfg.DB == nil || cfg.Now == nil || base == "" || cfg.App == "" || cfg.Tasks == nil ||
		cfg.UserID == nil || cfg.OrgID == nil || cfg.Page == nil || cfg.SettingsPage == nil {
		panic("invite: incomplete config")
	}
	i := &Invites{
		cfg: cfg, base: base,
		// How much mail an org can have sent, in all and to one address.
		perOrg:     httpx.NewLimiter(20, time.Hour, cfg.Now),
		perAddress: httpx.NewLimiter(3, time.Hour, cfg.Now),
		guesses:    httpx.NewBudget(10, 100, time.Hour, cfg.Now),
	}

	// Without email no invite can be sent, so none of these exist.
	needMail := func(c *fiber.Ctx) error {
		if cfg.Mail == nil {
			return fiber.ErrNotFound
		}
		return c.Next()
	}
	app.Post(CreatePath, needMail, httpx.RateLimit(30, 15*time.Minute, cfg.Now), i.create)
	app.Post(CreatePath+"/:id/revoke", needMail, i.revoke)
	app.Get(AcceptPath, needMail, func(c *fiber.Ctx) error {
		return cfg.Page(c, "Invitation", startForm())
	})
	app.Post(AcceptPath, needMail, httpx.RateLimit(20, 5*time.Minute, cfg.Now), i.accept)
	return i
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// isOwner reads the role from the database. lock holds the row until the
// transaction ends, so a demotion waits for it.
func isOwner(ctx context.Context, q querier, orgID, userID uuid.UUID, lock bool) (bool, error) {
	query := `SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2`
	if lock {
		query += ` FOR SHARE`
	}
	var role string
	err := q.QueryRowContext(ctx, query, orgID, userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("find role: %w", err)
	}
	return role == "owner", nil
}

// lockOrg makes invites and accepts of one org take turns, so the limit holds.
func lockOrg(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) (name string, limit int, err error) {
	// NO KEY: rows that only refer to the org are not held up.
	err = tx.QueryRowContext(ctx, `SELECT name, member_limit FROM orgs WHERE id = $1 FOR NO KEY UPDATE`, orgID).Scan(&name, &limit)
	if err != nil {
		err = fmt.Errorf("lock org: %w", err)
	}
	return name, limit, err
}

// allowed returns the signed-in owner and their org, or a refusal.
func (i *Invites) allowed(c *fiber.Ctx) (userID, orgID uuid.UUID, err error) {
	userID, orgID = i.cfg.UserID(c), i.cfg.OrgID(c)
	refused := fiber.NewError(fiber.StatusForbidden, notOwner)
	if userID == uuid.Nil || orgID == uuid.Nil || slices.Contains(i.cfg.BlockedUsers, userID) || slices.Contains(i.cfg.BlockedOrgs, orgID) {
		return userID, orgID, refused
	}
	ok, err := isOwner(c.UserContext(), i.cfg.DB, orgID, userID, false)
	if err == nil && !ok {
		err = refused
	}
	return userID, orgID, err
}

// Pending is an invite not yet accepted or expired.
type Pending struct {
	ID      uuid.UUID
	Email   string
	Expires time.Time
}

// Section is the Settings page's invite form and pending list. It is nil when
// the signed-in person cannot invite: mail is off, they are not an owner, or
// this is a blocked account or org.
func (i *Invites) Section(c *fiber.Ctx, errText, message string) (templ.Component, error) {
	if i.cfg.Mail == nil {
		return nil, nil
	}
	_, orgID, err := i.allowed(c)
	var refusal *fiber.Error
	if errors.As(err, &refusal) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ctx := c.UserContext()
	data := sectionData{Error: errText, Message: message, Location: time.UTC}
	if i.cfg.Zone != nil {
		data.Location = i.cfg.Zone(c)
	}
	rows, err := i.cfg.DB.QueryContext(ctx, `SELECT id, email, expires_at FROM invites
		WHERE org_id = $1 AND expires_at > $2 ORDER BY created_at, id LIMIT $3`, orgID, i.cfg.Now(), maxListed)
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var p Pending
		if err := rows.Scan(&p.ID, &p.Email, &p.Expires); err != nil {
			return nil, fmt.Errorf("list invites: %w", err)
		}
		data.Pending = append(data.Pending, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	if err := i.cfg.DB.QueryRowContext(ctx, `SELECT member_limit, (SELECT count(*) FROM memberships WHERE org_id = $1)
		FROM orgs WHERE id = $1`, orgID).Scan(&data.Limit, &data.Members); err != nil {
		return nil, fmt.Errorf("count members: %w", err)
	}
	return section(data), nil
}

func validEmail(email string) bool {
	return len(email) <= maxEmail && !strings.ContainsFunc(email, unicode.IsControl) && password.CheckEmail(email) == nil
}

// errRefused carries a message for the owner out of a transaction.
type errRefused string

func (e errRefused) Error() string { return string(e) }

func (i *Invites) create(c *fiber.Ctx) error {
	userID, orgID, err := i.allowed(c)
	if err != nil {
		return err
	}
	refuse := func(message string) error {
		c.Status(fiber.StatusUnprocessableEntity)
		return i.cfg.SettingsPage(c, message, "")
	}
	email := strings.TrimSpace(c.FormValue("email"))
	if !validEmail(email) {
		return refuse("Enter a valid email address.")
	}
	// Counted before anything about the address is looked up.
	if !i.perAddress.Allow(orgID.String()+"|"+strings.ToLower(email)) || !i.perOrg.Allow(orgID.String()) {
		return fiber.NewError(fiber.StatusTooManyRequests, "Too many invites. Try again in an hour.")
	}
	token, hash, err := session.NewToken()
	if err != nil {
		return err
	}
	org, inviter, err := i.store(c.UserContext(), orgID, userID, email, hash)
	var no errRefused
	if errors.As(err, &no) {
		return refuse(string(no))
	}
	if err != nil {
		return err
	}
	// Whether the address has an account is not looked up: the answer, the mail
	// and the time taken are the same either way.
	i.cfg.Tasks.Run(func() {
		i.send(orgID, email, "Join "+org+" on "+i.cfg.App, fmt.Sprintf(
			"%s invited you to join %s on %s.\n\n%s\n\n"+
				"The link works once, for 3 days. If you weren't expecting this, ignore this email.\n",
			inviter, org, i.cfg.App, i.base+AcceptPath+"#token="+token))
	})
	return i.cfg.SettingsPage(c, "", "Invite sent to "+email+". The link works for 3 days.")
}

// store saves an invite, replacing any the org already has for the address, and
// returns the org's name and the inviter's address for the email.
func (i *Invites) store(ctx context.Context, orgID, userID uuid.UUID, email, hash string) (org, inviter string, err error) {
	tx, err := i.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	org, limit, err := lockOrg(ctx, tx, orgID)
	if err != nil {
		return "", "", err
	}
	owner, err := isOwner(ctx, tx, orgID, userID, true)
	if err != nil {
		return "", "", err
	}
	if !owner {
		return "", "", fiber.NewError(fiber.StatusForbidden, notOwner)
	}
	var member bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND lower(u.email) = lower($2))`, orgID, email).Scan(&member); err != nil {
		return "", "", fmt.Errorf("check members: %w", err)
	}
	if member {
		return "", "", errRefused("That person is already a member.")
	}
	now := i.cfg.Now()
	if _, err := tx.ExecContext(ctx, `DELETE FROM invites WHERE org_id = $1 AND expires_at <= $2`, orgID, now); err != nil {
		return "", "", fmt.Errorf("drop expired invites: %w", err)
	}
	var taken int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM memberships WHERE org_id = $1)
		+ (SELECT count(*) FROM invites WHERE org_id = $1 AND expires_at > $2 AND lower(email) <> lower($3))`,
		orgID, now, email).Scan(&taken); err != nil {
		return "", "", fmt.Errorf("count members: %w", err)
	}
	if taken >= limit {
		return "", "", errRefused(fmt.Sprintf("This org can have at most %d people, counting pending invites.", limit))
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO invites (org_id, email, token_hash, invited_by_user_id, expires_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (org_id, lower(email)) DO UPDATE SET email = EXCLUDED.email, token_hash = EXCLUDED.token_hash,
			invited_by_user_id = EXCLUDED.invited_by_user_id, expires_at = EXCLUDED.expires_at, created_at = now()`,
		orgID, email, hash, userID, now.Add(Lifetime)); err != nil {
		return "", "", fmt.Errorf("store invite: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&inviter); err != nil {
		return "", "", fmt.Errorf("find inviter: %w", err)
	}
	return org, inviter, tx.Commit()
}

// send logs a failure without the message, which may hold the link.
func (i *Invites) send(orgID uuid.UUID, to, subject, text string) {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	err := i.cfg.Mail.Send(ctx, mail.Message{To: to, FromName: i.cfg.App, Subject: subject, Text: text, NoTracking: true})
	if err != nil {
		slog.Error("send invite email", "org", orgID, "error", err)
	}
}

func (i *Invites) revoke(c *fiber.Ctx) error {
	_, orgID, err := i.allowed(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return fiber.ErrNotFound
	}
	res, err := i.cfg.DB.ExecContext(c.UserContext(), `DELETE FROM invites WHERE id = $1 AND org_id = $2`, id, orgID)
	if err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fiber.ErrNotFound
	}
	return c.Redirect("/settings", fiber.StatusSeeOther)
}

// found is a live invite.
type found struct {
	id, orgID, inviter uuid.UUID
	email, org         string
}

var errDead = errors.New("invite: dead link")

// find returns the live invite a token belongs to, or errDead. An invite dies
// with its inviter's ownership.
func (i *Invites) find(ctx context.Context, token string) (found, error) {
	var v found
	if token == "" || len(token) > maxToken {
		return v, errDead
	}
	err := i.cfg.DB.QueryRowContext(ctx, `SELECT id, org_id, email, invited_by_user_id FROM invites
		WHERE token_hash = $1 AND expires_at > $2`, session.Hash(token), i.cfg.Now()).Scan(&v.id, &v.orgID, &v.email, &v.inviter)
	if errors.Is(err, sql.ErrNoRows) {
		return v, errDead
	}
	if err != nil {
		return v, fmt.Errorf("find invite: %w", err)
	}
	if slices.Contains(i.cfg.BlockedOrgs, v.orgID) || slices.Contains(i.cfg.BlockedUsers, v.inviter) {
		return v, errDead
	}
	owner, err := isOwner(ctx, i.cfg.DB, v.orgID, v.inviter, false)
	if err != nil {
		return v, err
	}
	if !owner {
		return v, errDead
	}
	if err := i.cfg.DB.QueryRowContext(ctx, `SELECT name FROM orgs WHERE id = $1`, v.orgID).Scan(&v.org); err != nil {
		return v, fmt.Errorf("find org: %w", err)
	}
	return v, nil
}

// account is the id of the account with this address, or uuid.Nil.
func (i *Invites) account(ctx context.Context, email string) (uuid.UUID, error) {
	var id uuid.UUID
	err := i.cfg.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE lower(email) = lower($1)`, email).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("find account: %w", err)
	}
	return id, nil
}

const (
	stepCreate = "create" // choose a password for a new account
	stepJoin   = "join"   // log in to an existing one
)

// accept takes the token alone first, to say which of the two forms applies,
// and then the token with that form. Telling its holder whether the address has
// an account gives nothing away: they read that address's mail.
func (i *Invites) accept(c *fiber.Ctx) error {
	ctx := c.UserContext()
	token, step := c.FormValue("token"), c.FormValue("step")
	page := func(status int, body templ.Component) error {
		c.Status(status)
		return i.cfg.Page(c, "Invitation", body)
	}
	dead := func() error {
		return page(fiber.StatusUnprocessableEntity, notice("Invite not valid", deadLink))
	}

	v, err := i.find(ctx, token)
	if errors.Is(err, errDead) {
		return dead()
	}
	if err != nil {
		return err
	}
	userID, err := i.account(ctx, v.email)
	if err != nil {
		return err
	}
	if slices.Contains(i.cfg.BlockedUsers, userID) {
		return dead()
	}
	join := func(status int, message string) error {
		return page(status, joinForm(v.org, v.email, token, message))
	}
	create := func(status int, message string) error {
		return page(status, createForm(v.org, v.email, token, message))
	}

	var hash string
	switch {
	case userID != uuid.Nil && step != stepJoin:
		return join(fiber.StatusOK, "")
	case userID == uuid.Nil && step != stepCreate:
		return create(fiber.StatusOK, "")
	case step == stepCreate:
		next := c.FormValue("new_password")
		if next != c.FormValue("confirm_password") {
			return create(fiber.StatusUnprocessableEntity, "The passwords do not match.")
		}
		hash, err = password.Hash(next)
		if msg, ok := apperr.Message(err); ok {
			return create(fiber.StatusUnprocessableEntity, msg)
		}
		if err != nil {
			return err
		}
	default:
		client, key := httpx.ClientKey(c), userID.String()
		if !i.guesses.Take(client, key) {
			return fiber.NewError(fiber.StatusTooManyRequests, "Too many tries. Try again in an hour.")
		}
		userID, err = password.Authenticate(ctx, i.cfg.DB, v.email, c.FormValue("password"))
		if errors.Is(err, password.ErrBadLogin) {
			return join(fiber.StatusUnprocessableEntity, "Wrong password.")
		}
		if err != nil {
			return err
		}
		i.guesses.Refund(client, key)
	}

	member, err := i.join(ctx, v, token, userID, hash)
	var no errRefused
	switch {
	case errors.Is(err, errDead):
		return dead()
	case errors.Is(err, errTaken):
		return join(fiber.StatusOK, "")
	case errors.As(err, &no):
		return page(fiber.StatusUnprocessableEntity, notice("Can't join yet", string(no)))
	case err != nil:
		return err
	case member:
		return page(fiber.StatusOK, notice("Already a member", "You are already a member of "+v.org+". Log in to continue."))
	}
	i.cfg.Tasks.Run(func() { i.sendAccepted(v) })
	return page(fiber.StatusOK, notice("You joined "+v.org, "Log in with "+v.email+" to continue."))
}

var errTaken = errors.New("invite: the address has an account now")

// join uses the invite up and adds the member, in one transaction: userID's
// account, or a new one with hash when userID is uuid.Nil. member reports that
// they were in the org already.
func (i *Invites) join(ctx context.Context, v found, token string, userID uuid.UUID, hash string) (member bool, err error) {
	tx, err := i.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	_, limit, err := lockOrg(ctx, tx, v.orgID)
	if err != nil {
		return false, err
	}
	owner, err := isOwner(ctx, tx, v.orgID, v.inviter, true)
	if err != nil {
		return false, err
	}
	if !owner {
		return false, errDead
	}
	// The one statement that uses the invite up: of two requests, one finds it.
	var email string
	err = tx.QueryRowContext(ctx, `DELETE FROM invites
		WHERE id = $1 AND org_id = $2 AND token_hash = $3 AND expires_at > $4 RETURNING email`,
		v.id, v.orgID, session.Hash(token), i.cfg.Now()).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errDead
	}
	if err != nil {
		return false, fmt.Errorf("use invite: %w", err)
	}
	if userID == uuid.Nil {
		err = tx.QueryRowContext(ctx, `INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id`, email, hash).Scan(&userID)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return false, errTaken
		}
		if err != nil {
			return false, fmt.Errorf("create account: %w", err)
		}
	}
	var members int
	if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE user_id = $2) > 0 FROM memberships WHERE org_id = $1`,
		v.orgID, userID).Scan(&members, &member); err != nil {
		return false, fmt.Errorf("count members: %w", err)
	}
	if member {
		return true, tx.Commit()
	}
	if members >= limit {
		return false, errRefused("This org is full. Ask the person who invited you to make room, then open the link again.")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'member')`, userID, v.orgID); err != nil {
		return false, fmt.Errorf("add member: %w", err)
	}
	return false, tx.Commit()
}

func (i *Invites) sendAccepted(v found) {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	var to string
	if err := i.cfg.DB.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, v.inviter).Scan(&to); err != nil {
		slog.Error("find inviter", "org", v.orgID, "error", err)
		return
	}
	i.send(v.orgID, to, v.email+" joined "+v.org+" on "+i.cfg.App, fmt.Sprintf(
		"%s accepted your invite and is now a member of %s.\n\nIf you didn't expect this, remove them on the members page.\n",
		v.email, v.org))
}
