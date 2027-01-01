package invite_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/account"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/invite"
	"github.com/drkgrntt/appkit/mail"
	"github.com/drkgrntt/appkit/password"
	"github.com/drkgrntt/appkit/session"
	"github.com/drkgrntt/appkit/sqllint"
)

// What the package comment asks of an app's tables.
var schema = []string{`
CREATE TABLE users (
	id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	email text NOT NULL,
	password_hash text NOT NULL
);
CREATE UNIQUE INDEX users_email_key ON users (lower(email));
CREATE TABLE orgs (
	id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	name text NOT NULL,
	member_limit integer NOT NULL DEFAULT 5
);
CREATE TABLE memberships (
	user_id uuid NOT NULL REFERENCES users (id),
	org_id uuid NOT NULL REFERENCES orgs (id),
	role text NOT NULL,
	PRIMARY KEY (user_id, org_id)
);
CREATE TABLE invites (
	id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	org_id uuid NOT NULL REFERENCES orgs (id),
	email text NOT NULL,
	token_hash text NOT NULL,
	invited_by_user_id uuid NOT NULL REFERENCES users (id),
	expires_at timestamptz NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX invites_org_email_key ON invites (org_id, lower(email));
CREATE UNIQUE INDEX invites_token_hash_key ON invites (token_hash);`}

const (
	base  = "https://app.test"
	pass  = "password123"
	owner = "owner@example.com"
	guest = "guest@example.com"
)

type fakeMail struct {
	mu   sync.Mutex
	sent []mail.Message
	err  error
}

func (f *fakeMail) Send(_ context.Context, m mail.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return f.err
}

type world struct {
	t     *testing.T
	db    *sql.DB
	app   *fiber.App
	inv   *invite.Invites
	mail  *fakeMail
	tasks *account.Tasks
	mu    sync.Mutex
	now   time.Time

	org, other, demoOrg        uuid.UUID
	owner, member, rival, demo uuid.UUID
}

func (w *world) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func newWorld(t *testing.T) *world { return newWorldWith(t, true) }

func newWorldWith(t *testing.T, withMail bool) *world {
	t.Helper()
	w := &world{t: t, db: pgtest.Open(t, schema...), mail: &fakeMail{}, tasks: account.NewTasks(),
		now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), demo: uuid.New(), demoOrg: uuid.New(),
		org: uuid.New(), other: uuid.New()}
	for id, name := range map[uuid.UUID]string{w.org: "Acme", w.other: "Other Co", w.demoOrg: "Demo"} {
		w.exec(`INSERT INTO orgs (id, name) VALUES ($1, $2)`, id, name)
	}
	w.owner = w.addUser(uuid.New(), owner)
	w.member = w.addUser(uuid.New(), "member@example.com")
	w.rival = w.addUser(uuid.New(), "rival@example.com")
	w.addUser(w.demo, "demo@example.com")
	w.join(w.owner, w.org, "owner")
	w.join(w.member, w.org, "member")
	w.join(w.rival, w.other, "owner")
	w.join(w.demo, w.demoOrg, "owner")

	w.app = fiber.New(fiber.Config{ErrorHandler: apperr.Handler, Immutable: true, StrictRouting: true, CaseSensitive: true})
	origin, err := httpx.SameOrigin(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.app.Use(origin)
	header := func(name string) func(*fiber.Ctx) uuid.UUID {
		return func(c *fiber.Ctx) uuid.UUID {
			id, _ := uuid.Parse(c.Get(name))
			return id
		}
	}
	render := func(c *fiber.Ctx, body templ.Component) error {
		c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
		return body.Render(c.UserContext(), c.Response().BodyWriter())
	}
	cfg := invite.Config{
		DB: w.db, Now: w.clock, BaseURL: base + "/", App: "testapp", Tasks: w.tasks,
		BlockedUsers: []uuid.UUID{w.demo}, BlockedOrgs: []uuid.UUID{w.demoOrg},
		UserID: header("X-User"), OrgID: header("X-Org"),
		Page: func(c *fiber.Ctx, _ string, body templ.Component) error { return render(c, body) },
		SettingsPage: func(c *fiber.Ctx, errText, message string) error {
			section, err := w.inv.Section(c, errText, message)
			if err != nil || section == nil {
				return errors.Join(err, c.SendString("no section"))
			}
			return render(c, section)
		},
	}
	if withMail {
		cfg.Mail = w.mail
	}
	w.inv = invite.Mount(w.app, cfg)
	// Stands in for an app's settings page.
	w.app.Get("/settings", func(c *fiber.Ctx) error { return cfg.SettingsPage(c, "", "") })
	return w
}

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Exec(query, args...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) count(query string, args ...any) (n int) {
	w.t.Helper()
	if err := w.db.QueryRow(query, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) addUser(id uuid.UUID, addr string) uuid.UUID {
	w.t.Helper()
	hash, err := password.Hash(pass)
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)`, id, addr, hash)
	return id
}

func (w *world) join(user, org uuid.UUID, role string) {
	w.exec(`INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, $3)`, user, org, role)
}

func (w *world) invites() int { return w.count(`SELECT count(*) FROM invites`) }

func (w *world) members(org uuid.UUID) int {
	return w.count(`SELECT count(*) FROM memberships WHERE org_id = $1`, org)
}

func (w *world) logsIn(addr, pw string) bool {
	_, err := password.Authenticate(context.Background(), w.db, addr, pw)
	return err == nil
}

type req struct {
	method, path, ip, origin, host string
	user, org                      uuid.UUID
	form                           url.Values
}

// send is safe from any goroutine.
func (w *world) send(r req) (*http.Response, string, error) {
	q := httptest.NewRequest(r.method, r.path, strings.NewReader(r.form.Encode()))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.origin == "" {
		r.origin = base
	}
	if r.host != "" {
		q.Host = r.host
		q.Header.Set("X-Forwarded-Host", r.host)
	}
	q.Header.Set("Origin", r.origin)
	q.Header.Set("X-Real-IP", r.ip)
	q.Header.Set("X-User", r.user.String())
	q.Header.Set("X-Org", r.org.String())
	res, err := w.app.Test(q, -1)
	if err != nil {
		return nil, "", err
	}
	b, _ := io.ReadAll(res.Body)
	return res, string(b), nil
}

func (w *world) do(r req) (int, string) {
	w.t.Helper()
	res, body, err := w.send(r)
	if err != nil {
		w.t.Fatal(err)
	}
	return res.StatusCode, body
}

// invite has user, working in org, invite an address.
func (w *world) invite(user, org uuid.UUID, addr string) (int, string) {
	w.t.Helper()
	return w.do(req{method: "POST", path: invite.CreatePath, user: user, org: org, form: url.Values{"email": {addr}}})
}

func (w *world) mails() []mail.Message {
	w.tasks.Wait()
	w.mail.mu.Lock()
	defer w.mail.mu.Unlock()
	out := w.mail.sent
	w.mail.sent = nil
	return out
}

// token invites addr into Acme and returns the emailed token.
func (w *world) token(addr string) string {
	w.t.Helper()
	if code, body := w.invite(w.owner, w.org, addr); code != 200 {
		w.t.Fatalf("invite: %d %s", code, body)
	}
	m := w.mails()
	if len(m) != 1 {
		w.t.Fatalf("%d mails, want 1", len(m))
	}
	_, after, ok := strings.Cut(m[0].Text, base+invite.AcceptPath+"#token=")
	if !ok {
		w.t.Fatalf("no link in %q", m[0].Text)
	}
	return strings.Fields(after)[0]
}

func (w *world) accept(form url.Values) (int, string) {
	w.t.Helper()
	return w.do(req{method: "POST", path: invite.AcceptPath, form: form})
}

func createForm(token, pw string) url.Values {
	return url.Values{"token": {token}, "step": {"create"}, "new_password": {pw}, "confirm_password": {pw}}
}

func joinForm(token, pw string) url.Values {
	return url.Values{"token": {token}, "step": {"join"}, "password": {pw}}
}

const dead = "expired, was revoked or was already used"

func TestPublic(t *testing.T) {
	if !invite.Public("/accept-invite") {
		t.Error("the accept page needs a session")
	}
	for _, p := range []string{invite.CreatePath, "/accept-invite/", "/settings", "/"} {
		if invite.Public(p) {
			t.Errorf("%s is public", p)
		}
	}
}

func TestWithoutMailThereIsNoFeature(t *testing.T) {
	w := newWorldWith(t, false)
	for _, r := range []req{
		{method: "POST", path: invite.CreatePath, form: url.Values{"email": {guest}}},
		{method: "POST", path: invite.CreatePath + "/" + uuid.NewString() + "/revoke"},
		{method: "GET", path: invite.AcceptPath},
		{method: "POST", path: invite.AcceptPath, form: url.Values{"token": {"x"}}},
	} {
		r.user, r.org = w.owner, w.org
		if code, _ := w.do(r); code != 404 {
			t.Errorf("%s %s: %d, want 404", r.method, r.path, code)
		}
	}
	if _, body := w.do(req{method: "GET", path: "/settings", user: w.owner, org: w.org}); body != "no section" {
		t.Errorf("settings offers invites: %s", body)
	}
	if w.invites() != 0 {
		t.Error("an invite was made")
	}
}

func TestOnlyAnOwnerOfTheSessionsOrgInvites(t *testing.T) {
	w := newWorld(t)
	for name, c := range map[string]struct{ user, org uuid.UUID }{
		"a member":            {w.member, w.org},
		"another org's owner": {w.rival, w.org},
		"nobody":              {uuid.Nil, w.org},
		"the demo org":        {w.demo, w.demoOrg},
		"an owner, no org":    {w.owner, uuid.Nil},
		"the demo user":       {w.demo, w.org},
	} {
		if code, _ := w.invite(c.user, c.org, guest); code != 403 {
			t.Errorf("%s invites: %d, want 403", name, code)
		}
		if _, body := w.do(req{method: "GET", path: "/settings", user: c.user, org: c.org}); body != "no section" {
			t.Errorf("%s is shown the invite section", name)
		}
	}
	if w.invites() != 0 || len(w.mails()) != 0 {
		t.Fatal("a refused invite did something")
	}

	// The org is the session's. The form cannot name another, or a role.
	orgs := w.count(`SELECT count(*) FROM orgs`)
	form := url.Values{"email": {guest}, "org_id": {w.other.String()}, "role": {"owner"}}
	if code, body := w.do(req{method: "POST", path: invite.CreatePath, user: w.owner, org: w.org, form: form}); code != 200 {
		t.Fatalf("invite: %d %s", code, body)
	}
	if n := w.count(`SELECT count(*) FROM invites WHERE org_id = $1`, w.org); n != 1 || w.invites() != 1 {
		t.Error("the invite is not for the session's org")
	}
	if w.count(`SELECT count(*) FROM orgs`) != orgs {
		t.Error("an org was created")
	}

	// A demoted owner loses it at once.
	w.exec(`UPDATE memberships SET role = 'member' WHERE user_id = $1`, w.owner)
	if code, _ := w.invite(w.owner, w.org, "two@example.com"); code != 403 {
		t.Errorf("a demoted owner invites: %d", code)
	}
}

func TestTheInviteAndItsEmail(t *testing.T) {
	w := newWorld(t)
	form := url.Values{"email": {"  Guest@Example.com "}}
	code, body := w.do(req{method: "POST", path: invite.CreatePath, user: w.owner, org: w.org, form: form, host: "evil.test"})
	if code != 200 {
		t.Fatalf("invite: %d %s", code, body)
	}
	m := w.mails()
	if len(m) != 1 || m[0].To != "Guest@Example.com" || m[0].FromName != "testapp" || !m[0].NoTracking {
		t.Fatalf("mail: %+v", m)
	}
	if strings.Contains(m[0].Text, "evil.test") || !strings.Contains(m[0].Text, base+"/accept-invite#token=") ||
		!strings.Contains(m[0].Text, "Acme") || !strings.Contains(m[0].Text, owner) {
		t.Errorf("mail text: %q", m[0].Text)
	}
	token := strings.Fields(strings.SplitN(m[0].Text, "#token=", 2)[1])[0]
	if w.count(`SELECT count(*) FROM invites WHERE token_hash = $1 AND expires_at = $2`, session.Hash(token), w.now.Add(72*time.Hour)) != 1 {
		t.Error("want the hash stored with a 3 day expiry")
	}
	if w.count(`SELECT count(*) FROM invites WHERE token_hash = $1`, token) != 0 {
		t.Error("the token is stored as it is")
	}
	if strings.Contains(body, token) || !strings.Contains(body, "Guest@Example.com") {
		t.Errorf("settings page: %s", body)
	}
	for _, bad := range []string{"", "nope", "a@b.co\r\nBcc: x@y.co", "Name <a@b.co>", strings.Repeat("a", 250) + "@b.co"} {
		if code, _ := w.invite(w.owner, w.org, bad); code != 422 {
			t.Errorf("invite %q: %d, want 422", bad, code)
		}
	}
	if w.invites() != 1 || len(w.mails()) != 0 {
		t.Error("a refused address made an invite")
	}
}

func TestTheAnswerDoesNotSayWhetherAnAccountExists(t *testing.T) {
	w := newWorld(t)
	_, unknown := w.invite(w.owner, w.org, "xxxxx@example.com")
	m1 := w.mails()
	_, known := w.invite(w.owner, w.org, "rival@example.com")
	m2 := w.mails()
	strip := func(s, addr string) string {
		// The pending list differs only in addresses and ids.
		head, _, _ := strings.Cut(s, "<ul")
		return strings.ReplaceAll(head, addr, "ADDR")
	}
	if strip(unknown, "xxxxx@example.com") != strip(known, "rival@example.com") {
		t.Errorf("answers differ:\n%s\n%s", unknown, known)
	}
	if len(m1) != 1 || len(m2) != 1 || m1[0].Subject != m2[0].Subject {
		t.Error("the mail differs")
	}
	// A member of this org is on the owner's members page already.
	if code, body := w.invite(w.owner, w.org, "MEMBER@example.com"); code != 422 || !strings.Contains(body, "already a member") {
		t.Errorf("inviting a member: %d %s", code, body)
	}
}

func TestInvitingAgainReplacesTheLink(t *testing.T) {
	w := newWorld(t)
	first := w.token(guest)
	second := w.token("GUEST@example.com")
	if w.invites() != 1 {
		t.Fatalf("%d invites, want 1", w.invites())
	}
	if code, body := w.accept(url.Values{"token": {first}}); code != 422 || !strings.Contains(body, dead) {
		t.Errorf("the old link: %d %s", code, body)
	}
	if code, _ := w.accept(url.Values{"token": {second}}); code != 200 {
		t.Errorf("the new link: %d", code)
	}
}

func TestTheCapCountsPendingInvites(t *testing.T) {
	w := newWorld(t) // 2 members, limit 5
	for _, a := range []string{"a@x.co", "b@x.co", "c@x.co"} {
		if code, _ := w.invite(w.owner, w.org, a); code != 200 {
			t.Fatalf("invite %s: %d", a, code)
		}
	}
	code, body := w.invite(w.owner, w.org, "d@x.co")
	if code != 422 || !strings.Contains(body, "at most 5") {
		t.Fatalf("a sixth: %d %s", code, body)
	}
	// Asking again for a pending one takes no new place.
	if code, _ := w.invite(w.owner, w.org, "a@x.co"); code != 200 {
		t.Errorf("resend at the cap: %d", code)
	}
	// The operator raises one org's limit.
	w.exec(`UPDATE orgs SET member_limit = 6 WHERE id = $1`, w.org)
	if code, _ := w.invite(w.owner, w.org, "d@x.co"); code != 200 {
		t.Errorf("after raising the limit: %d", code)
	}
	// Expired invites free their places.
	w.now = w.now.Add(invite.Lifetime)
	w.exec(`UPDATE orgs SET member_limit = 3 WHERE id = $1`, w.org)
	if code, _ := w.invite(w.owner, w.org, "e@x.co"); code != 200 {
		t.Errorf("after expiry: %d", code)
	}
	if w.invites() != 1 {
		t.Errorf("%d invites kept, want the live one", w.invites())
	}
}

func TestTheCapHoldsUnderConcurrentInvites(t *testing.T) {
	w := newWorld(t)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := w.send(req{method: "POST", path: invite.CreatePath, user: w.owner, org: w.org,
				ip: "10.0.0." + string(rune('a'+i)), form: url.Values{"email": {string(rune('a'+i)) + "@x.co"}}})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if w.invites() != 3 {
		t.Errorf("%d pending invites, want 3", w.invites())
	}
}

func TestRevoke(t *testing.T) {
	w := newWorld(t)
	token := w.token(guest)
	var id string
	if err := w.db.QueryRow(`SELECT id FROM invites`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := invite.CreatePath + "/" + id + "/revoke"
	if _, body := w.do(req{method: "GET", path: "/settings", user: w.owner, org: w.org}); !strings.Contains(body, guest) || !strings.Contains(body, `action="`+path+`"`) {
		t.Errorf("pending list: %s", body)
	}
	if _, body := w.do(req{method: "GET", path: "/settings", user: w.rival, org: w.other}); strings.Contains(body, guest) {
		t.Error("another org sees the invite")
	}
	for name, c := range map[string]struct {
		user, org uuid.UUID
		path      string
		want      int
	}{
		"another org's owner": {w.rival, w.other, path, 404},
		"a member":            {w.member, w.org, path, 403},
		"nobody":              {uuid.Nil, w.org, path, 403},
		"a bad id":            {w.owner, w.org, invite.CreatePath + "/nope/revoke", 404},
		"an unknown id":       {w.owner, w.org, invite.CreatePath + "/" + uuid.NewString() + "/revoke", 404},
	} {
		if code, _ := w.do(req{method: "POST", path: c.path, user: c.user, org: c.org}); code != c.want {
			t.Errorf("%s revokes: %d, want %d", name, code, c.want)
		}
	}
	if code, _ := w.do(req{method: "POST", path: path, user: w.owner, org: w.org, origin: "https://evil.test"}); code != 403 {
		t.Errorf("cross-origin revoke: %d", code)
	}
	if w.invites() != 1 {
		t.Fatal("a refused revoke removed it")
	}
	if code, _ := w.do(req{method: "POST", path: path, user: w.owner, org: w.org}); code != 303 {
		t.Fatalf("revoke: %d", code)
	}
	if code, body := w.accept(createForm(token, "guest-password")); code != 422 || !strings.Contains(body, dead) {
		t.Errorf("a revoked link: %d %s", code, body)
	}
}

func TestANewPersonAccepts(t *testing.T) {
	w := newWorld(t)
	token := w.token(guest)

	code, page := w.do(req{method: "GET", path: invite.AcceptPath + "?token=" + token})
	if code != 200 || strings.Contains(page, token) || !strings.Contains(page, `src="`+account.ScriptPath+`"`) ||
		strings.Count(page, "<script") != 1 {
		t.Errorf("GET: %d %s", code, page)
	}
	if code, page = w.accept(url.Values{"token": {token}}); code != 200 || !strings.Contains(page, `name="new_password"`) {
		t.Fatalf("with the token: %d %s", code, page)
	}
	for _, bad := range []url.Values{
		createForm(token, "short"),
		{"token": {token}, "step": {"create"}, "new_password": {"guest-password"}, "confirm_password": {"different-password"}},
	} {
		if code, page := w.accept(bad); code != 422 || !strings.Contains(page, token) {
			t.Errorf("a typing mistake: %d", code)
		}
	}
	if code, _ := w.do(req{method: "POST", path: invite.AcceptPath, origin: "https://evil.test", form: createForm(token, "guest-password")}); code != 403 {
		t.Errorf("cross-origin accept: %d", code)
	}
	if w.invites() != 1 || w.members(w.org) != 2 {
		t.Fatal("a refused accept changed something")
	}

	orgs := w.count(`SELECT count(*) FROM orgs`)
	form := createForm(token, "guest-password")
	form.Set("email", "someone-else@example.com")
	form.Set("role", "owner")
	form.Set("org_id", w.other.String())
	if code, page = w.accept(form); code != 200 || !strings.Contains(page, "Acme") {
		t.Fatalf("accept: %d %s", code, page)
	}
	if !w.logsIn(guest, "guest-password") {
		t.Error("the chosen password does not log in")
	}
	if w.count(`SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id
		WHERE u.email = $1 AND m.org_id = $2 AND m.role = 'member'`, guest, w.org) != 1 || w.members(w.other) != 1 {
		t.Error("want a member of the inviting org only")
	}
	if w.invites() != 0 || w.count(`SELECT count(*) FROM orgs`) != orgs {
		t.Error("the invite is still there, or an org was made")
	}
	m := w.mails()
	if len(m) != 1 || m[0].To != owner || !strings.Contains(m[0].Text, guest) || strings.Contains(m[0].Text, token) {
		t.Errorf("mail to the inviter: %+v", m)
	}

	// Single use.
	for _, f := range []url.Values{{"token": {token}}, createForm(token, "other-password"), joinForm(token, "guest-password")} {
		if code, page := w.accept(f); code != 422 || !strings.Contains(page, dead) {
			t.Errorf("reuse: %d %s", code, page)
		}
	}
}

func TestDeadLinks(t *testing.T) {
	w := newWorld(t)
	token := w.token(guest)
	refused := func(why string) {
		t.Helper()
		for _, f := range []url.Values{{"token": {token}}, createForm(token, "guest-password")} {
			if code, page := w.accept(f); code != 422 || !strings.Contains(page, dead) {
				t.Errorf("%s: %d %s", why, code, page)
			}
		}
	}
	for _, f := range []url.Values{{}, {"token": {"made-up"}}, {"token": {strings.Repeat("x", 5000)}}} {
		if code, page := w.accept(f); code != 422 || !strings.Contains(page, dead) {
			t.Errorf("a bad token: %d", code)
		}
	}
	w.now = w.now.Add(invite.Lifetime - time.Second)
	if code, _ := w.accept(url.Values{"token": {token}}); code != 200 {
		t.Errorf("just before expiry: %d", code)
	}
	w.now = w.now.Add(time.Second)
	refused("expired")
	w.now = w.now.Add(-time.Hour)

	w.exec(`UPDATE memberships SET role = 'member' WHERE user_id = $1`, w.owner)
	refused("the inviter is no longer an owner")
	w.exec(`DELETE FROM memberships WHERE user_id = $1`, w.owner)
	refused("the inviter left the org")
	if w.members(w.org) != 1 || w.count(`SELECT count(*) FROM users WHERE email = $1`, guest) != 0 {
		t.Error("a dead link made an account")
	}
}

func TestAnExistingAccountLogsInToAccept(t *testing.T) {
	w := newWorld(t)
	token := w.token("Rival@example.com")
	code, page := w.accept(url.Values{"token": {token}})
	if code != 200 || !strings.Contains(page, `name="password"`) || strings.Contains(page, "new_password") {
		t.Fatalf("want a password to log in with: %d %s", code, page)
	}
	// It cannot be taken over by "creating" it again.
	if code, page := w.accept(createForm(token, "taken-over-password")); code != 200 || !strings.Contains(page, `name="password"`) {
		t.Errorf("create over an account: %d %s", code, page)
	}
	if code, _ := w.accept(joinForm(token, "wrong-password")); code != 422 {
		t.Errorf("wrong password: %d", code)
	}
	if w.members(w.org) != 2 || !w.logsIn("rival@example.com", pass) {
		t.Fatal("something changed without the password")
	}
	form := joinForm(token, pass)
	form.Set("new_password", "ignored-password")
	if code, page := w.accept(form); code != 200 {
		t.Fatalf("join: %d %s", code, page)
	}
	if w.members(w.org) != 3 || w.members(w.other) != 1 || !w.logsIn("rival@example.com", pass) {
		t.Error("want the account added, and left otherwise alone")
	}
	if m := w.mails(); len(m) != 1 || m[0].To != owner {
		t.Errorf("mail: %+v", m)
	}
}

func TestGuessingAPasswordOnTheAcceptPageIsCapped(t *testing.T) {
	w := newWorld(t)
	token := w.token("rival@example.com")
	for i := range 10 {
		if code, _ := w.accept(joinForm(token, "wrong-password")); code != 422 {
			t.Fatalf("guess %d: %d", i, code)
		}
	}
	if code, _ := w.accept(joinForm(token, pass)); code != 429 {
		t.Errorf("after 10 wrong guesses: %d, want 429", code)
	}
}

func TestTheDemoAccountCannotAccept(t *testing.T) {
	w := newWorld(t)
	token := w.token("demo@example.com")
	for _, f := range []url.Values{{"token": {token}}, joinForm(token, pass), createForm(token, "new-password-1")} {
		if code, page := w.accept(f); code != 422 || !strings.Contains(page, dead) {
			t.Errorf("demo accept: %d %s", code, page)
		}
	}
	if w.members(w.org) != 2 {
		t.Error("the demo account joined")
	}
	// An invite planted in the demo org is dead too.
	w.exec(`INSERT INTO invites (org_id, email, token_hash, invited_by_user_id, expires_at)
		VALUES ($1, 'z@x.co', $2, $3, $4)`, w.demoOrg, session.Hash("planted"), w.demo, w.now.Add(time.Hour))
	if code, _ := w.accept(createForm("planted", "new-password-1")); code != 422 || w.members(w.demoOrg) != 1 {
		t.Errorf("accept into the demo org: %d", code)
	}
}

func TestAFullOrgRefusesAtAccept(t *testing.T) {
	w := newWorld(t)
	token := w.token(guest)
	w.exec(`UPDATE orgs SET member_limit = 2 WHERE id = $1`, w.org)
	code, page := w.accept(createForm(token, "guest-password"))
	if code != 422 || !strings.Contains(page, "full") {
		t.Fatalf("full org: %d %s", code, page)
	}
	if w.invites() != 1 || w.count(`SELECT count(*) FROM users WHERE email = $1`, guest) != 0 {
		t.Error("a refused accept used the invite or left an account")
	}
}

func TestAlreadyAMember(t *testing.T) {
	w := newWorld(t)
	token := w.token("rival@example.com")
	w.join(w.rival, w.org, "owner")
	code, page := w.accept(joinForm(token, pass))
	if code != 200 || !strings.Contains(page, "already a member") {
		t.Fatalf("accept: %d %s", code, page)
	}
	if w.count(`SELECT count(*) FROM memberships WHERE user_id = $1 AND org_id = $2 AND role = 'owner'`, w.rival, w.org) != 1 {
		t.Error("their role changed")
	}
}

func TestOneLinkAcceptedManyTimesAtOnce(t *testing.T) {
	w := newWorld(t)
	token := w.token(guest)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners int
	)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, body, err := w.send(req{method: "POST", path: invite.AcceptPath, ip: "10.0.1." + string(rune('a'+i)), form: createForm(token, "guest-password")})
			if err != nil {
				t.Error(err)
				return
			}
			if res.StatusCode >= 500 {
				t.Errorf("accept: %d", res.StatusCode)
			}
			if strings.Contains(body, "You joined") {
				mu.Lock()
				winners++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if winners != 1 || w.members(w.org) != 3 || w.count(`SELECT count(*) FROM users WHERE email = $1`, guest) != 1 {
		t.Errorf("winners=%d members=%d", winners, w.members(w.org))
	}
	if n := len(w.mails()); n != 1 {
		t.Errorf("%d mails to the inviter", n)
	}
}

func TestRateLimits(t *testing.T) {
	w := newWorld(t)
	// One address gets at most 3 emails an hour from an org.
	for i := range 3 {
		if code, _ := w.invite(w.owner, w.org, guest); code != 200 {
			t.Fatalf("send %d: %d", i, code)
		}
	}
	if code, _ := w.invite(w.owner, w.org, strings.ToUpper(guest)); code != 429 {
		t.Errorf("a fourth to one address: %d", code)
	}
	if n := len(w.mails()); n != 3 {
		t.Errorf("%d mails", n)
	}
	// And an org at most 20 invites an hour, however they are spread.
	w.now = w.now.Add(2 * time.Hour)
	last := 0
	for i := range 21 {
		addr := string(rune('a'+i)) + "@y.co"
		w.exec(`DELETE FROM invites`)
		last, _ = w.do(req{method: "POST", path: invite.CreatePath, user: w.owner, org: w.org, ip: addr, form: url.Values{"email": {addr}}})
	}
	if last != 429 {
		t.Errorf("the 21st invite in an hour: %d", last)
	}
	// Tries at the accept page are capped per client.
	for range 20 {
		last, _ = w.accept(url.Values{"token": {"nope"}})
	}
	if code, _ := w.accept(url.Values{"token": {"nope"}}); code != 429 {
		t.Errorf("the 21st try: %d (before it %d)", code, last)
	}
}

func TestTheTokenIsNeverLogged(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	w := newWorld(t)
	w.mail.err = errors.New("provider is down")
	token := w.token(guest)
	w.accept(createForm(token, "guest-password"))
	w.mails()
	w.db.Close() // every query now fails
	w.accept(url.Values{"token": {token}})
	if !strings.Contains(logs.String(), "provider is down") {
		t.Fatalf("expected a logged send failure: %s", logs.String())
	}
	for _, secret := range []string{token, "guest-password", "#token="} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logged: %q", secret)
		}
	}
}

func TestEverySQLStatementFiltersByOrg(t *testing.T) {
	sqllint.Rules{Tables: []string{"invites"}}.Scan(t, 5, ".")
}

// The owner is checked again inside the accepting transaction: a demotion that
// lands between reading the link and using it still stops the accept.
func TestADemotionDuringAcceptStopsIt(t *testing.T) {
	w := newWorld(t)
	token := w.token(guest)
	tx, err := w.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// Holds the accept at the org's lock.
	if _, err := tx.Exec(`SELECT 1 FROM orgs WHERE id = $1 FOR UPDATE`, w.org); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		code int
		body string
	}
	done := make(chan answer, 1)
	go func() {
		res, body, err := w.send(req{method: "POST", path: invite.AcceptPath, form: createForm(token, "guest-password")})
		if err != nil {
			done <- answer{body: err.Error()}
			return
		}
		done <- answer{res.StatusCode, body}
	}()
	for start := time.Now(); w.count(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'`) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the accept never reached the lock")
		}
	}
	if _, err := tx.Exec(`UPDATE memberships SET role = 'member' WHERE user_id = $1`, w.owner); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if a := <-done; a.code != 422 || !strings.Contains(a.body, dead) {
		t.Errorf("accept: %d %s", a.code, a.body)
	}
	if w.members(w.org) != 2 {
		t.Error("they joined")
	}
}
