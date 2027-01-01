package account

import (
	"context"
	"database/sql"
	"errors"
	"io"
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

	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/mail"
	"github.com/drkgrntt/appkit/password"
	"github.com/drkgrntt/appkit/session"
)

// What the package comment asks of an app's tables.
var schema = []string{`
CREATE TABLE users (
	id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	email text NOT NULL,
	password_hash text NOT NULL,
	updated_at timestamptz NOT NULL DEFAULT now(),
	reset_token_hash text, reset_expires_at timestamptz,
	new_email text, email_token_hash text, email_expires_at timestamptz
);
CREATE UNIQUE INDEX users_email_key ON users (lower(email));
CREATE TABLE sessions (user_id uuid NOT NULL);
CREATE TABLE recovered (user_id uuid NOT NULL);
CREATE FUNCTION users_drop_account_links() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	NEW.reset_token_hash := NULL; NEW.reset_expires_at := NULL;
	NEW.new_email := NULL; NEW.email_token_hash := NULL; NEW.email_expires_at := NULL;
	RETURN NEW;
END $$;
CREATE TRIGGER users_drop_account_links BEFORE UPDATE OF password_hash, email ON users
	FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash OR OLD.email IS DISTINCT FROM NEW.email)
	EXECUTE FUNCTION users_drop_account_links();`}

const base = "https://app.test"

type fakeMail struct {
	mu   sync.Mutex
	sent []mail.Message
	hold chan struct{} // set to stall every send
}

func (f *fakeMail) Send(_ context.Context, m mail.Message) error {
	if f.hold != nil {
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return nil
}

type world struct {
	t     *testing.T
	db    *sql.DB
	app   *fiber.App
	mail  *fakeMail
	tasks *Tasks
	now   time.Time
	demo  uuid.UUID
	user  uuid.UUID
}

const (
	email = "me@example.com"
	pass  = "password123"
)

func newWorld(t *testing.T, withMail bool) *world {
	t.Helper()
	if withMail {
		return newWorldSending(t, nil)
	}
	return newWorldWith(t, nil, false)
}

// newWorldSending sends through sender, or the world's own fake when nil.
func newWorldSending(t *testing.T, sender mail.Sender) *world {
	t.Helper()
	return newWorldWith(t, sender, true)
}

func newWorldWith(t *testing.T, sender mail.Sender, withMail bool) *world {
	t.Helper()
	w := &world{t: t, db: pgtest.Open(t, schema...), mail: &fakeMail{}, tasks: NewTasks(),
		now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), demo: uuid.New()}
	w.user = w.addUser(uuid.New(), email)
	w.addUser(w.demo, "demo@example.com")
	w.app = fiber.New(fiber.Config{ErrorHandler: apperr.Handler, Immutable: true, StrictRouting: true, CaseSensitive: true})
	origin, err := httpx.SameOrigin(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.app.Use(origin)
	cfg := Config{
		DB: w.db, Now: func() time.Time { return w.now }, BaseURL: base + "/", App: "testapp",
		Blocked: []uuid.UUID{w.demo}, Tasks: w.tasks,
		EndSessions: func(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
			return err
		},
		// Records that the reset hook ran, and ends sessions as it must.
		OnReset: func(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovered VALUES ($1)`, id); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
			return err
		},
		ResetNote: "The app's note about tokens.",
		SignedIn: func(c *fiber.Ctx) (uuid.UUID, error) {
			id, _ := uuid.Parse(c.Get("X-User"))
			return id, nil
		},
		// The test says who is signed in with a header.
		UserID: func(c *fiber.Ctx) uuid.UUID {
			id, _ := uuid.Parse(c.Get("X-User"))
			return id
		},
		ClearSession: func(c *fiber.Ctx) { c.Set("X-Cleared", "yes") },
		Page: func(c *fiber.Ctx, title string, body templ.Component) error {
			c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
			return body.Render(c.UserContext(), c.Response().BodyWriter())
		},
		AccountPage: func(c *fiber.Ctx, errText, message string) error {
			return c.SendString("error=" + errText + " message=" + message)
		},
	}
	if withMail {
		cfg.Mail = w.mail
		if sender != nil {
			cfg.Mail = sender
		}
	}
	Mount(w.app, cfg)
	return w
}

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Exec(query, args...); err != nil {
		w.t.Fatal(err)
	}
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

func (w *world) signIn(id uuid.UUID) { w.exec(`INSERT INTO sessions VALUES ($1)`, id) }

func (w *world) count(query string, args ...any) (n int) {
	w.t.Helper()
	if err := w.db.QueryRow(query, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) sessions() int { return w.count(`SELECT count(*) FROM sessions`) }

type req struct {
	method, path, ip, origin string
	user                     uuid.UUID
	form                     url.Values
}

func (w *world) do(r req) (*http.Response, string) {
	w.t.Helper()
	q := httptest.NewRequest(r.method, r.path, strings.NewReader(r.form.Encode()))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.origin == "" {
		r.origin = base
	}
	q.Header.Set("Origin", r.origin)
	q.Header.Set("X-Real-IP", r.ip)
	if r.user != uuid.Nil {
		q.Header.Set("X-User", r.user.String())
	}
	res, err := w.app.Test(q, -1)
	if err != nil {
		w.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func (w *world) post(path string, form url.Values) (int, string) {
	w.t.Helper()
	res, body := w.do(req{method: "POST", path: path, form: form})
	return res.StatusCode, body
}

// mails waits for sending to finish, then returns and forgets what was sent.
func (w *world) mails() []mail.Message {
	w.tasks.Wait()
	w.mail.mu.Lock()
	defer w.mail.mu.Unlock()
	out := w.mail.sent
	w.mail.sent = nil
	return out
}

func tokenIn(t *testing.T, m mail.Message, path string) string {
	t.Helper()
	_, after, ok := strings.Cut(m.Text, base+path+"#token=")
	if !ok {
		t.Fatalf("no %s link in %q", path, m.Text)
	}
	return strings.Fields(after)[0]
}

func (w *world) forgot(addr string) (int, string) {
	return w.post(ForgotPath, url.Values{"email": {addr}})
}

// resetToken asks for a link and returns its token.
func (w *world) resetToken() string {
	w.t.Helper()
	w.forgot(email)
	m := w.mails()
	if len(m) != 1 {
		w.t.Fatalf("%d mails, want 1", len(m))
	}
	return tokenIn(w.t, m[0], ResetPath)
}

func resetForm2(token, next, confirm string) url.Values {
	return url.Values{"token": {token}, "new_password": {next}, "confirm_password": {confirm}}
}

func (w *world) reset(token, next string) (int, string) {
	return w.post(ResetPath, resetForm2(token, next, next))
}

func (w *world) logsIn(addr, pw string) bool {
	_, err := password.Authenticate(context.Background(), w.db, addr, pw)
	return err == nil
}

func TestForgotAndReset(t *testing.T) {
	w := newWorld(t, true)
	w.signIn(w.user)
	w.signIn(w.user)
	w.signIn(w.demo)
	w.forgot("  ME@example.com ")
	m := w.mails()
	if len(m) != 1 || m[0].To != email || m[0].FromName != "testapp" || !m[0].NoTracking {
		t.Fatalf("mail: %+v", m)
	}
	token := tokenIn(t, m[0], ResetPath)
	if n := w.count(`SELECT count(*) FROM users WHERE reset_token_hash = $1`, session.Hash(token)); n != 1 {
		t.Error("the token is not stored as its hash")
	}
	if n := w.count(`SELECT count(*) FROM users WHERE reset_token_hash = $1`, token); n != 0 {
		t.Error("the token is stored as it is")
	}

	// Opening the link changes nothing and holds no token.
	res, page := w.do(req{method: "GET", path: ResetPath + "?token=" + token})
	if res.StatusCode != 200 || strings.Contains(page, token) || !strings.Contains(page, ScriptPath) {
		t.Errorf("GET: %d %s", res.StatusCode, page)
	}

	for _, bad := range []url.Values{resetForm2(token, "new-password-1", "other-password"), resetForm2(token, "short", "short")} {
		if code, page := w.post(ResetPath, bad); code != 422 || !strings.Contains(page, token) {
			t.Errorf("a typing mistake: %d", code)
		}
	}
	if !w.logsIn(email, pass) || w.sessions() != 3 {
		t.Fatal("a refused reset changed something")
	}

	res, page = w.do(req{method: "POST", path: ResetPath, form: resetForm2(token, "new-password-1", "new-password-1")})
	if res.StatusCode != 200 || res.Header.Get("X-Cleared") != "yes" {
		t.Fatalf("reset: %d %s", res.StatusCode, page)
	}
	if w.logsIn(email, pass) || !w.logsIn(email, "new-password-1") {
		t.Error("the password did not change")
	}
	if w.count(`SELECT count(*) FROM sessions WHERE user_id = $1`, w.user) != 0 || w.sessions() != 1 {
		t.Error("sessions were not ended, or someone else's were")
	}
	if w.count(`SELECT count(*) FROM recovered WHERE user_id = $1`, w.user) != 1 {
		t.Error("the reset hook did not run")
	}
	const note = "The app&#39;s note about tokens."
	if !strings.Contains(page, note) {
		t.Errorf("the page lacks the app's note: %s", page)
	}
	m = w.mails()
	if len(m) != 1 || m[0].To != email || !strings.Contains(m[0].Subject, "password was changed") ||
		!strings.Contains(m[0].Text, "The app's note") || strings.Contains(m[0].Text, "#token=") {
		t.Errorf("no word that the password changed: %+v", m)
	}
	// Single use.
	if code, _ := w.reset(token, "new-password-2"); code != 422 || !w.logsIn(email, "new-password-1") {
		t.Errorf("reused link: %d", code)
	}
}

func TestResetRefusals(t *testing.T) {
	w := newWorld(t, true)
	for _, token := range []string{"", "made-up", strings.Repeat("a", 5000)} {
		if code, _ := w.reset(token, "new-password-1"); code != 422 {
			t.Errorf("token %.10q: %d", token, code)
		}
	}
	token := w.resetToken()
	w.now = w.now.Add(Lifetime)
	if code, _ := w.reset(token, "new-password-1"); code != 422 || !w.logsIn(email, pass) {
		t.Errorf("expired link: %d", code)
	}

	// A newer link replaces the older one.
	w = newWorld(t, true)
	first := w.resetToken()
	second := w.resetToken()
	if code, _ := w.reset(first, "new-password-1"); code != 422 {
		t.Errorf("a replaced link: %d", code)
	}
	w.now = w.now.Add(Lifetime - time.Second)
	if code, _ := w.reset(second, "new-password-1"); code != 200 {
		t.Errorf("a link just before it expires: %d", code)
	}
}

// Two uses at once of one link: exactly one works.
func TestResetLinkUsedTwiceAtOnce(t *testing.T) {
	w := newWorld(t, true)
	token := w.resetToken()
	codes := make(chan int, 2)
	for _, pw := range []string{"new-password-1", "new-password-2"} {
		go func() {
			code, _ := w.reset(token, pw)
			codes <- code
		}()
	}
	a, b := <-codes, <-codes
	if !(a == 200 && b == 422 || a == 422 && b == 200) {
		t.Errorf("got %d and %d", a, b)
	}
}

func TestAnyPasswordOrEmailChangeDropsLinks(t *testing.T) {
	for _, change := range []string{
		`UPDATE users SET password_hash = 'other' WHERE id = $1`,
		`UPDATE users SET email = 'moved@example.com' WHERE id = $1`,
	} {
		w := newWorld(t, true)
		token := w.resetToken()
		w.do(req{method: "POST", path: EmailPath, user: w.user, form: emailForm("new@example.com", pass)})
		confirm := tokenIn(t, w.mails()[1], ConfirmPath)
		w.exec(change, w.user)
		if code, _ := w.reset(token, "new-password-1"); code != 422 {
			t.Errorf("reset link after %s: %d", change, code)
		}
		if code, _ := w.confirm(confirm); code != 422 {
			t.Errorf("email link after %s: %d", change, code)
		}
	}
}

// Nothing about the answer, or the time to give it, says whether an address has
// an account.
func TestForgotDoesNotSayWhoHasAnAccount(t *testing.T) {
	w := newWorld(t, true)
	w.mail.hold = make(chan struct{})
	// With sending stalled, the answers still come back: it is done afterwards.
	code1, known := w.forgot(email)
	code2, unknown := w.forgot("nobody@example.com")
	code3, demo := w.forgot("demo@example.com")
	close(w.mail.hold)
	if code1 != 200 || code2 != 200 || code3 != 200 || known != unknown || known != demo {
		t.Errorf("answers differ: %d %d %d", code1, code2, code3)
	}
	if m := w.mails(); len(m) != 1 || m[0].To != email {
		t.Errorf("mail: %+v", m)
	}
	if w.count(`SELECT count(*) FROM users WHERE reset_token_hash IS NOT NULL AND id = $1`, w.demo) != 0 {
		t.Error("the demo account got a link")
	}
	for _, bad := range []string{"", "not-an-email", "a@b.co, c@d.co", strings.Repeat("a", 300) + "@b.co", "a@b.co\r\nBcc: x@y.co"} {
		// Each from its own client, clear of the per-client limit.
		res, _ := w.do(req{method: "POST", path: ForgotPath, ip: "10.3.3." + string(rune('1'+len(bad)%9)), form: url.Values{"email": {bad}}})
		if res.StatusCode != 422 {
			t.Errorf("%.20q: %d", bad, res.StatusCode)
		}
	}
}

func TestForgotIsRateLimited(t *testing.T) {
	w := newWorld(t, true)
	// Per address, from anywhere: the answer stays the same and no more is sent.
	var first string
	for i := 0; i < 6; i++ {
		res, page := w.do(req{method: "POST", path: ForgotPath, ip: "10.0.0." + string(rune('1'+i)), form: url.Values{"email": {email}}})
		if res.StatusCode != 200 {
			t.Fatalf("try %d: %d", i, res.StatusCode)
		}
		if i == 0 {
			first = page
		} else if page != first {
			t.Errorf("try %d answered differently", i)
		}
	}
	if m := w.mails(); len(m) != 3 {
		t.Errorf("%d mails for one address, want 3", len(m))
	}
	// Per client, whatever address.
	for i := 0; i < 6; i++ {
		res, _ := w.do(req{method: "POST", path: ForgotPath, ip: "10.1.1.1", form: url.Values{"email": {string(rune('a'+i)) + "@b.co"}}})
		if want := map[bool]int{true: 200, false: 429}[i < 5]; res.StatusCode != want {
			t.Errorf("client try %d: %d, want %d", i, res.StatusCode, want)
		}
	}
	for _, path := range []string{ResetPath, ConfirmPath} {
		last := 0
		for i := 0; i < 11; i++ {
			res, _ := w.do(req{method: "POST", path: path, ip: "10.2.2.2", form: url.Values{"token": {"guess"}}})
			last = res.StatusCode
		}
		if last != 429 {
			t.Errorf("%s: 11th guess %d, want 429", path, last)
		}
	}
}

func emailForm(next, current string) url.Values {
	return url.Values{"new_email": {next}, "current_password": {current}}
}

func (w *world) changeEmail(next, current string) (int, string) {
	res, body := w.do(req{method: "POST", path: EmailPath, user: w.user, form: emailForm(next, current)})
	return res.StatusCode, body
}

// confirm presses the button on an email link, signed in as the usual user.
func (w *world) confirm(token string) (int, string) {
	res, body := w.do(req{method: "POST", path: ConfirmPath, user: w.user, form: url.Values{"token": {token}}})
	return res.StatusCode, body
}

func TestConfirmingNeedsThatAccountsSession(t *testing.T) {
	w := newWorld(t, true)
	other := w.addUser(uuid.New(), "other@example.com")
	w.changeEmail("new@example.com", pass)
	token := tokenIn(t, w.mails()[1], ConfirmPath)

	res, page := w.do(req{method: "GET", path: ConfirmPath})
	if res.StatusCode != 200 || !strings.Contains(page, "open the link in the email again") || strings.Contains(page, ScriptPath) {
		t.Errorf("signed out GET: %d %s", res.StatusCode, page)
	}
	if res, page := w.do(req{method: "GET", path: ConfirmPath, user: w.user}); res.StatusCode != 200 || !strings.Contains(page, ScriptPath) {
		t.Errorf("signed in GET: %d %s", res.StatusCode, page)
	}
	for _, c := range []struct {
		user uuid.UUID
		code int
	}{{uuid.Nil, 401}, {other, 403}, {w.demo, 403}} {
		res, page := w.do(req{method: "POST", path: ConfirmPath, user: c.user, form: url.Values{"token": {token}}})
		if res.StatusCode != c.code || strings.Contains(page, token) {
			t.Errorf("user %s: %d, want %d", c.user, res.StatusCode, c.code)
		}
	}
	if !w.logsIn(email, pass) || w.logsIn("new@example.com", pass) {
		t.Fatal("someone else's confirm changed the email")
	}
	// None of that used the link up.
	if code, _ := w.confirm(token); code != 200 || !w.logsIn("new@example.com", pass) {
		t.Errorf("the owner, afterwards: %d", code)
	}
}

// ctxMail records the state of each send's context as the next one starts.
type ctxMail struct {
	mu   sync.Mutex
	to   []string
	ctxs []context.Context
	// live is whether earlier contexts were still live when each send began.
	live []bool
}

func (m *ctxMail) Send(ctx context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	live := false
	for _, c := range m.ctxs {
		live = live || c.Err() == nil
	}
	m.to, m.ctxs, m.live = append(m.to, msg.To), append(m.ctxs, ctx), append(m.live, live)
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return errors.New("no time left")
	}
	return nil
}

// The warning to the old address goes first, and neither message can use up the
// other's time.
func TestTheOldAddressIsWarnedFirstWithItsOwnTimeout(t *testing.T) {
	m := &ctxMail{}
	w := newWorldSending(t, m)
	w.changeEmail("new@example.com", pass)
	w.tasks.Wait()
	if len(m.to) != 2 || m.to[0] != email || m.to[1] != "new@example.com" {
		t.Fatalf("order: %v", m.to)
	}
	if m.live[1] {
		t.Error("the second send shares the first's time")
	}
}

// A password or email that changes between the check and the write stops the
// link from being stored: otherwise it would outlive the change.
func TestNoLinkIsStoredOverAChangeMadeMeanwhile(t *testing.T) {
	for _, change := range []string{
		`UPDATE users SET password_hash = 'other' WHERE id = $1`,
		`UPDATE users SET email = 'moved@example.com' WHERE id = $1`,
	} {
		for kind, ask := range map[string]func(w *world){
			"reset": func(w *world) { w.forgot(email) },
			"email": func(w *world) { w.changeEmail("new@example.com", pass) },
		} {
			w := newWorld(t, true)
			tx, err := w.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(change, w.user); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				ask(w)
				w.tasks.Wait()
			}()
			// The request has read the old row and is waiting to write.
			for i := 0; w.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == 0; i++ {
				if i > 500 {
					t.Fatal("the write never waited")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			<-done
			if w.count(`SELECT count(*) FROM users WHERE reset_token_hash IS NOT NULL OR email_token_hash IS NOT NULL`) != 0 {
				t.Errorf("%s after %s: a link was stored", kind, change)
			}
			if m := w.mails(); len(m) != 0 {
				t.Errorf("%s after %s: mail went: %+v", kind, change, m)
			}
		}
	}
}

func TestSignOutEverywhereCancelsPendingLinks(t *testing.T) {
	w := newWorld(t, true)
	reset := w.resetToken()
	w.changeEmail("new@example.com", pass)
	confirm := tokenIn(t, w.mails()[1], ConfirmPath)
	if res, _ := w.do(req{method: "POST", path: SignOutPath, user: w.user}); res.StatusCode != 303 {
		t.Fatalf("sign out: %d", res.StatusCode)
	}
	if code, _ := w.reset(reset, "new-password-1"); code != 422 {
		t.Errorf("reset link: %d", code)
	}
	if code, _ := w.confirm(confirm); code != 422 {
		t.Errorf("email link: %d", code)
	}
}

func TestChangeEmail(t *testing.T) {
	w := newWorld(t, true)
	w.signIn(w.user)
	code, body := w.changeEmail("new@example.com", pass)
	if code != 200 || !strings.Contains(body, "Check new@example.com") {
		t.Fatalf("request: %d %s", code, body)
	}
	m := w.mails()
	if len(m) != 2 || m[0].To != email || m[1].To != "new@example.com" || strings.Contains(m[0].Text, "#token=") {
		t.Fatalf("mails: %+v", m)
	}
	token := tokenIn(t, m[1], ConfirmPath)
	if !w.logsIn(email, pass) || w.logsIn("new@example.com", pass) {
		t.Fatal("changed before confirming")
	}
	if w.count(`SELECT count(*) FROM users WHERE email_token_hash = $1`, session.Hash(token)) != 1 {
		t.Error("the token is not stored as its hash")
	}
	if res, page := w.do(req{method: "GET", path: ConfirmPath + "?token=" + token}); res.StatusCode != 200 || strings.Contains(page, token) || !w.logsIn(email, pass) {
		t.Errorf("GET used the link: %d", res.StatusCode)
	}
	if code, page := w.confirm(token); code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	if w.logsIn(email, pass) || !w.logsIn("new@example.com", pass) {
		t.Error("the email did not change")
	}
	if m := w.mails(); len(m) != 1 || m[0].To != email || !strings.Contains(m[0].Text, "new@example.com") {
		t.Errorf("notice: %+v", m)
	}
	if code, _ := w.confirm(token); code != 422 {
		t.Errorf("reused link: %d", code)
	}
}

func TestChangeEmailRefusals(t *testing.T) {
	w := newWorld(t, true)
	w.addUser(uuid.New(), "taken@example.com")
	for _, c := range []struct{ next, pw, want string }{
		{"new@example.com", "wrong-password", "current password is wrong"},
		{"not-an-email", pass, "valid email"},
		{"ME@example.com", pass, "already your email"},
	} {
		if code, body := w.changeEmail(c.next, c.pw); code != 422 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %s", c.want, code, body)
		}
	}
	if m := w.mails(); len(m) != 0 {
		t.Errorf("refusals sent mail: %+v", m)
	}
	// The demo account, and nobody.
	for _, id := range []uuid.UUID{w.demo, uuid.Nil} {
		res, _ := w.do(req{method: "POST", path: EmailPath, user: id, form: emailForm("new@example.com", pass)})
		if res.StatusCode != 403 {
			t.Errorf("user %s: %d, want 403", id, res.StatusCode)
		}
	}
	// Someone else's address gets the same answer as a free one, and no link.
	code, body := w.changeEmail("Taken@example.com", pass)
	m := w.mails()
	if code != 200 || !strings.Contains(body, "Check Taken@example.com") || len(m) != 1 || m[0].To != email {
		t.Errorf("taken: %d %s %+v", code, body, m)
	}
	if w.count(`SELECT count(*) FROM users WHERE email_token_hash IS NOT NULL`) != 0 {
		t.Error("a link was stored")
	}
}

func TestEmailLinkExpiresAndRechecksTheAddress(t *testing.T) {
	w := newWorld(t, true)
	w.changeEmail("new@example.com", pass)
	token := tokenIn(t, w.mails()[1], ConfirmPath)
	w.now = w.now.Add(Lifetime)
	if code, _ := w.confirm(token); code != 422 || !w.logsIn(email, pass) {
		t.Errorf("expired: %d", code)
	}
	w.changeEmail("new@example.com", pass)
	token = tokenIn(t, w.mails()[1], ConfirmPath)
	// Taken between asking and confirming, in another letter case.
	w.addUser(uuid.New(), "NEW@example.com")
	code, page := w.confirm(token)
	if code != 422 || !strings.Contains(page, "Another account") || !w.logsIn(email, pass) {
		t.Errorf("taken at confirm: %d %s", code, page)
	}
}

func TestChangeEmailIsRateLimited(t *testing.T) {
	w := newWorld(t, true)
	for i := 0; i < 5; i++ {
		if code, _ := w.changeEmail("new@example.com", pass); code != 200 {
			t.Fatalf("change %d: %d", i, code)
		}
	}
	if code, _ := w.changeEmail("new@example.com", pass); code != 429 {
		t.Errorf("sixth change: %d", code)
	}
	w = newWorld(t, true)
	for i := 0; i < 10; i++ {
		w.changeEmail("new@example.com", "guess")
	}
	if code, _ := w.changeEmail("new@example.com", pass); code != 429 {
		t.Errorf("after 10 wrong guesses: %d", code)
	}
}

func TestSignOutEverywhere(t *testing.T) {
	w := newWorld(t, false) // it needs no email
	other := w.addUser(uuid.New(), "other@example.com")
	w.signIn(w.user)
	w.signIn(w.user)
	w.signIn(other)
	w.signIn(w.demo)
	for _, id := range []uuid.UUID{w.demo, uuid.Nil} {
		if res, _ := w.do(req{method: "POST", path: SignOutPath, user: id}); res.StatusCode != 403 {
			t.Errorf("user %s: %d", id, res.StatusCode)
		}
	}
	if res, _ := w.do(req{method: "POST", path: SignOutPath, user: w.user, origin: "https://evil.test"}); res.StatusCode != 403 || w.sessions() != 4 {
		t.Fatalf("cross-origin: %d", res.StatusCode)
	}
	res, _ := w.do(req{method: "POST", path: SignOutPath, user: w.user})
	if res.StatusCode != 303 || res.Header.Get("X-Cleared") != "yes" {
		t.Fatalf("sign out: %d", res.StatusCode)
	}
	if w.sessions() != 2 {
		t.Errorf("%d sessions left, want the other two accounts'", w.sessions())
	}
}

func TestWithoutEmail(t *testing.T) {
	w := newWorld(t, false)
	for _, path := range []string{ForgotPath, ResetPath, ConfirmPath} {
		for _, method := range []string{"GET", "POST"} {
			if res, _ := w.do(req{method: method, path: path, form: url.Values{"email": {email}}}); res.StatusCode != 404 {
				t.Errorf("%s %s: %d", method, path, res.StatusCode)
			}
		}
	}
	if code, _ := w.changeEmail("new@example.com", pass); code != 404 {
		t.Errorf("change email: %d", code)
	}
}

func TestPublicPaths(t *testing.T) {
	for _, p := range []string{ForgotPath, ResetPath, ConfirmPath, ScriptPath} {
		if !Public(p) {
			t.Errorf("%s should be public", p)
		}
	}
	for _, p := range []string{EmailPath, SignOutPath, "/account", ForgotPath + "/", "/reset-password/x"} {
		if Public(p) {
			t.Errorf("%s should need a session", p)
		}
	}
}

func TestSendFailureIsNotFatal(t *testing.T) {
	tasks := NewTasks()
	tasks.run(func() { panic(errors.New("boom")) })
	tasks.Wait()
}
