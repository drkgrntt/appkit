package oauth_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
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

	"github.com/drkgrntt/appkit/account"
	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/httpx"
	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/mail"
	"github.com/drkgrntt/appkit/oauth"
	"github.com/drkgrntt/appkit/session"
)

const (
	base        = "https://app.test"
	claude      = "https://claude.ai/api/mcp/auth_callback"
	chatgpt     = "https://chatgpt.com/connector_platform_oauth_redirect"
	loopback    = "http://localhost:5000/callback"
	formType    = "application/x-www-form-urlencoded"
	stateSample = "st ate&=1"
)

// What the package comment asks of an app's tables.
const common = `
CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL, password_hash text NOT NULL);
CREATE TABLE oauth_clients (
	id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL, redirect_uris jsonb NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now());
CREATE FUNCTION users_end_oauth() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	UPDATE oauth_grants SET revoked_at = now() WHERE user_id = NEW.id AND revoked_at IS NULL;
	RETURN NULL;
END $$;
CREATE TRIGGER users_end_oauth AFTER UPDATE OF password_hash ON users FOR EACH ROW
	WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash) EXECUTE FUNCTION users_end_oauth();`

const grantColumns = `
	id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
	client_name text NOT NULL, redirect_host text NOT NULL, can_write boolean NOT NULL DEFAULT false,
	created_at timestamptz NOT NULL DEFAULT now(), last_used_at timestamptz, revoked_at timestamptz,`

const tokenColumns = `
	token_hash text PRIMARY KEY, grant_id uuid NOT NULL,
	kind text NOT NULL CHECK (kind IN ('code', 'access', 'refresh')),
	expires_at timestamptz NOT NULL, used_at timestamptz, retried_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
	redirect_uri text NOT NULL DEFAULT '', code_challenge text NOT NULL DEFAULT '',`

const orgSchema = common + `
CREATE TABLE orgs (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL);
CREATE TABLE memberships (
	user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, org_id uuid NOT NULL REFERENCES orgs ON DELETE CASCADE,
	role text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (user_id, org_id));
CREATE TABLE oauth_grants (` + grantColumns + `
	user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, org_id uuid NOT NULL,
	UNIQUE (org_id, id),
	FOREIGN KEY (user_id, org_id) REFERENCES memberships (user_id, org_id) ON DELETE CASCADE);
CREATE TABLE oauth_tokens (` + tokenColumns + `
	user_id uuid NOT NULL, org_id uuid NOT NULL,
	FOREIGN KEY (org_id, grant_id) REFERENCES oauth_grants (org_id, id) ON DELETE CASCADE);`

const userSchema = common + `
CREATE TABLE oauth_grants (` + grantColumns + `
	user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, org_id uuid, UNIQUE (user_id, id));
CREATE TABLE oauth_tokens (` + tokenColumns + `
	user_id uuid NOT NULL, org_id uuid,
	FOREIGN KEY (user_id, grant_id) REFERENCES oauth_grants (user_id, id) ON DELETE CASCADE);`

type fakeMail struct {
	mu   sync.Mutex
	sent []mail.Message
}

func (f *fakeMail) Send(_ context.Context, m mail.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return nil
}

type world struct {
	t      *testing.T
	db     *sql.DB
	app    *fiber.App
	store  oauth.Store
	server *oauth.Server
	mail   *fakeMail
	tasks  *account.Tasks
	mu     sync.Mutex
	now    time.Time

	// onSignedIn, if set, changes what SignedIn answers, and may do things
	// between the consent page's checks.
	onSignedIn func(uuid.UUID) uuid.UUID

	owner, member, demo, other uuid.UUID
	org, org2, demoOrg         uuid.UUID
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

func newWorld(t *testing.T, orgs bool, second ...oauth.SecondFactor) *world {
	t.Helper()
	schema := userSchema
	if orgs {
		schema = orgSchema
	}
	w := &world{t: t, db: pgtest.Open(t, schema), mail: &fakeMail{}, tasks: account.NewTasks(),
		now:   time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
		owner: uuid.New(), member: uuid.New(), demo: uuid.New(), other: uuid.New(),
		org: uuid.New(), org2: uuid.New(), demoOrg: uuid.New()}
	for id, email := range map[uuid.UUID]string{w.owner: "owner@example.com", w.member: "member@example.com", w.demo: "demo@example.com", w.other: "other@example.com"} {
		w.exec(`INSERT INTO users (id, email, password_hash) VALUES ($1, $2, 'h')`, id, email)
	}
	options := oauth.Options{Name: "testapp", BlockedUsers: []uuid.UUID{w.demo}}
	if orgs {
		for id, name := range map[uuid.UUID]string{w.org: "Acme", w.org2: "Other Co", w.demoOrg: "Demo Co"} {
			w.exec(`INSERT INTO orgs (id, name) VALUES ($1, $2)`, id, name)
		}
		w.join(w.owner, w.org, "owner")
		w.join(w.member, w.org, "member")
		w.join(w.other, w.org2, "owner")
		w.join(w.demo, w.demoOrg, "owner")
		options.Orgs, options.BlockedOrgs = true, []uuid.UUID{w.demoOrg}
	}
	w.store = oauth.New(options)
	w.app = fiber.New(fiber.Config{ErrorHandler: apperr.Handler, Immutable: true, StrictRouting: true, CaseSensitive: true})
	same, err := httpx.SameOrigin(base, oauth.CookieFree)
	if err != nil {
		t.Fatal(err)
	}
	w.app.Use(httpx.SecurityHeaders(httpx.HeaderConfig{}), same)
	// The header stands in for the cookie. It queries as a real session lookup
	// does, so a test with a small pool sees what the lookup needs.
	signedIn := func(c *fiber.Ctx, q session.Querier) (uuid.UUID, error) {
		id, _ := uuid.Parse(c.Get("X-User"))
		if w.onSignedIn != nil {
			id = w.onSignedIn(id)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var one int
		if err := q.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
			return uuid.Nil, err
		}
		return id, nil
	}
	var factor oauth.SecondFactor
	if len(second) > 0 {
		factor = second[0]
	}
	w.server = oauth.Mount(w.app, oauth.Config{
		SecondFactor: factor,
		DB:           w.db, Now: w.clock, BaseURL: base + "/", App: "testapp", Store: w.store,
		Mail: w.mail, Tasks: w.tasks, SecureCookies: true, SignedIn: signedIn,
		Logout: func(c *fiber.Ctx) error { c.Set("X-Logged-Out", "yes"); return nil },
		UserID: func(c *fiber.Ctx) uuid.UUID { id, _ := signedIn(c, w.db); return id },
		OrgID: func(c *fiber.Ctx) uuid.UUID {
			id, _ := uuid.Parse(c.Get("X-Org"))
			return id
		},
		Page: func(c *fiber.Ctx, title string, body templ.Component) error {
			c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
			return body.Render(c.UserContext(), c.Response().BodyWriter())
		},
	})
	w.app.Get("/section", func(c *fiber.Ctx) error {
		section, err := w.server.Section(c)
		if err != nil {
			return err
		}
		if section == nil {
			return c.SendString("none")
		}
		return section.Render(c.UserContext(), c.Response().BodyWriter())
	})
	w.app.Get("/after", func(c *fiber.Ctx) error { return c.SendString(oauth.AfterLogin(c, "/home")) })
	return w
}

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Exec(query, args...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) join(user, org uuid.UUID, role string) {
	w.exec(`INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, $3)`, user, org, role)
}

func (w *world) count(query string, args ...any) (n int) {
	w.t.Helper()
	if err := w.db.QueryRow(query, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

type req struct {
	method, path, body, contentType, origin, ip, cookie string
	user, org                                           uuid.UUID
}

func (w *world) do(r req) (*http.Response, string) {
	w.t.Helper()
	q := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
	if r.contentType != "" {
		q.Header.Set("Content-Type", r.contentType)
	}
	if r.origin != "none" {
		if r.origin == "" {
			r.origin = base
		}
		q.Header.Set("Origin", r.origin)
	}
	q.Header.Set("X-Real-IP", r.ip)
	if r.cookie != "" {
		q.Header.Set("Cookie", r.cookie)
	}
	if r.user != uuid.Nil {
		q.Header.Set("X-User", r.user.String())
	}
	if r.org != uuid.Nil {
		q.Header.Set("X-Org", r.org.String())
	}
	res, err := w.app.Test(q, -1)
	if err != nil {
		w.t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

func decode(t *testing.T, body string) map[string]any {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("not JSON: %q", body)
	}
	return m
}

func (w *world) registerRaw(body, ip string) (*http.Response, string) {
	return w.do(req{method: "POST", path: oauth.RegisterPath, body: body, contentType: "application/json", origin: "none", ip: ip})
}

func (w *world) register(name string, uris ...string) string {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"client_name": name, "redirect_uris": uris, "token_endpoint_auth_method": "none"})
	res, out := w.registerRaw(string(body), "")
	if res.StatusCode != 201 {
		w.t.Fatalf("register: %d %s", res.StatusCode, out)
	}
	return decode(w.t, out)["client_id"].(string)
}

// A PKCE pair. The verifier is made up at run time.
func pkce() (verifier, challenge string) {
	verifier = strings.Repeat(uuid.NewString(), 2)[:50]
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func authValues(client, redirect, challenge string) url.Values {
	return url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"state": {stateSample}, "resource": {base + "/mcp"}, "scope": {"mcp"},
	}
}

func clone(v url.Values) url.Values {
	out := url.Values{}
	for k, s := range v {
		out[k] = append([]string(nil), s...)
	}
	return out
}

func (w *world) authorize(user uuid.UUID, v url.Values) (*http.Response, string) {
	return w.do(req{method: "GET", path: oauth.AuthorizePath + "?" + v.Encode(), user: user, origin: "none"})
}

func (w *world) consent(user uuid.UUID, v url.Values) (*http.Response, string) {
	return w.do(req{method: "POST", path: oauth.AuthorizePath, body: v.Encode(), contentType: formType, user: user})
}

func location(t *testing.T, res *http.Response) (string, url.Values) {
	t.Helper()
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	u.RawQuery = ""
	return u.String(), q
}

// connection is one client's consented, unexchanged code.
type connection struct {
	client, redirect, code, verifier string
}

func (w *world) allow(user, org uuid.UUID, redirect string, write bool) connection {
	w.t.Helper()
	client := w.register("Claude", redirect)
	return w.allowClient(client, user, org, redirect, write)
}

func (w *world) allowClient(client string, user, org uuid.UUID, redirect string, write bool) connection {
	w.t.Helper()
	verifier, challenge := pkce()
	v := authValues(client, redirect, challenge)
	v.Set("decision", "allow")
	if org != uuid.Nil {
		v.Set("org_id", org.String())
	}
	if write {
		v.Set("allow_write", "1")
	}
	res, body := w.consent(user, v)
	if res.StatusCode != 303 {
		w.t.Fatalf("consent: %d %s", res.StatusCode, body)
	}
	to, q := location(w.t, res)
	if to != redirect || q.Get("code") == "" || q.Get("state") != stateSample || q.Get("iss") != base {
		w.t.Fatalf("redirected to %s %v", to, q)
	}
	return connection{client, redirect, q.Get("code"), verifier}
}

func (c connection) codeForm() url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {c.code}, "client_id": {c.client},
		"redirect_uri": {c.redirect}, "code_verifier": {c.verifier}, "resource": {base + "/mcp"}}
}

type pair struct {
	access, refresh string
	status          int
	err             string
}

func (w *world) token(v url.Values) pair {
	w.t.Helper()
	res, body := w.do(req{method: "POST", path: oauth.TokenPath, body: v.Encode(), contentType: formType, origin: "none"})
	if res.Header.Get("Cache-Control") != "no-store" {
		w.t.Errorf("token answer may be cached: %q", res.Header.Get("Cache-Control"))
	}
	m := decode(w.t, body)
	p := pair{status: res.StatusCode}
	p.access, _ = m["access_token"].(string)
	p.refresh, _ = m["refresh_token"].(string)
	p.err, _ = m["error"].(string)
	if p.status == 200 && (p.access == "" || p.refresh == "" || m["token_type"] != "Bearer" || m["expires_in"] != float64(3600)) {
		w.t.Errorf("token answer: %s", body)
	}
	return p
}

func (w *world) exchange(c connection) pair {
	w.t.Helper()
	p := w.token(c.codeForm())
	if p.status != 200 {
		w.t.Fatalf("exchange: %d %s", p.status, p.err)
	}
	return p
}

func (w *world) refresh(c connection, refresh string) pair {
	w.t.Helper()
	return w.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {c.client}, "resource": {base + "/mcp"}})
}

func (w *world) use(access string) (oauth.Grant, error) {
	return w.store.Authenticate(context.Background(), w.db, access, w.clock())
}

func (w *world) dead(what, access string) {
	w.t.Helper()
	if _, err := w.use(access); !errors.Is(err, oauth.ErrExpired) || !errors.Is(err, apikey.ErrNoToken) {
		w.t.Errorf("%s: the access token gives %v, want ErrExpired", what, err)
	}
}

// connected returns a connection and its first tokens.
func (w *world) connected() (connection, pair) {
	w.t.Helper()
	c := w.allow(w.owner, w.org, claude, true)
	return c, w.exchange(c)
}

func TestMetadata(t *testing.T) {
	w := newWorld(t, true)
	for _, path := range []string{oauth.ResourcePath, oauth.ResourcePath + "/mcp"} {
		res, body := w.do(req{method: "GET", path: path, origin: "none"})
		m := decode(t, body)
		if res.StatusCode != 200 || m["resource"] != base+"/mcp" || m["authorization_servers"].([]any)[0] != base {
			t.Errorf("%s: %d %s", path, res.StatusCode, body)
		}
	}
	res, body := w.do(req{method: "GET", path: oauth.ServerPath, origin: "none"})
	m := decode(t, body)
	for key, want := range map[string]any{
		"issuer": base, "authorization_endpoint": base + oauth.AuthorizePath, "token_endpoint": base + oauth.TokenPath,
		"registration_endpoint": base + oauth.RegisterPath, "authorization_response_iss_parameter_supported": true,
	} {
		if m[key] != want {
			t.Errorf("%s = %v", key, m[key])
		}
	}
	if res.StatusCode != 200 || m["code_challenge_methods_supported"].([]any)[0] != "S256" || m["token_endpoint_auth_methods_supported"].([]any)[0] != "none" {
		t.Errorf("metadata: %s", body)
	}
	// Both clients would prefer a client id document, which is not supported.
	if _, ok := m["client_id_metadata_document_supported"]; ok {
		t.Error("client id documents are advertised")
	}
	for _, path := range []string{oauth.ServerPath + "/mcp", "/.well-known/openid-configuration"} {
		if res, _ := w.do(req{method: "GET", path: path, origin: "none"}); res.StatusCode != 404 || !oauth.Public(path) {
			t.Errorf("%s: %d public=%v", path, res.StatusCode, oauth.Public(path))
		}
	}
	if oauth.MetadataURL(base+"/") != base+oauth.ResourcePath+"/mcp" {
		t.Error(oauth.MetadataURL(base))
	}
}

func TestPaths(t *testing.T) {
	for _, p := range []string{oauth.AuthorizePath, oauth.TokenPath, oauth.RegisterPath, oauth.ResourcePath, oauth.ResourcePath + "/mcp", oauth.ServerPath} {
		if !oauth.Public(p) {
			t.Errorf("%s is not public", p)
		}
	}
	for _, p := range []string{"/", "/oauth", "/oauth/token/", "/oauth/tokens", "/settings", oauth.RevokePath + "/x/revoke", "/.well-known/other"} {
		if oauth.Public(p) || oauth.CookieFree(p) {
			t.Errorf("%s is open", p)
		}
	}
	if !oauth.CookieFree(oauth.TokenPath) || !oauth.CookieFree(oauth.RegisterPath) || oauth.CookieFree(oauth.AuthorizePath) {
		t.Error("only token and register skip the same-origin check")
	}
}

func TestRegisterAccepts(t *testing.T) {
	w := newWorld(t, true)
	for _, uri := range []string{claude, chatgpt, "https://chatgpt.com/connector/oauth/Ab-9_x", loopback, "http://127.0.0.1/callback"} {
		res, body := w.registerRaw(`{"redirect_uris":["`+uri+`"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"]}`, "")
		m := decode(t, body)
		if res.StatusCode != 201 || m["client_id"] == "" || m["token_endpoint_auth_method"] != "none" || m["redirect_uris"].([]any)[0] != uri {
			t.Errorf("%s: %d %s", uri, res.StatusCode, body)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("cacheable")
		}
	}
}

func TestRegisterRefuses(t *testing.T) {
	w := newWorld(t, true)
	redirect := func(uri string) string { b, _ := json.Marshal(uri); return `{"redirect_uris":[` + string(b) + `]}` }
	for name, body := range map[string]string{
		"another host":       redirect("https://evil.example.com/api/mcp/auth_callback"),
		"lookalike":          redirect("https://claude.ai.evil.example.com/api/mcp/auth_callback"),
		"plain http":         redirect("http://claude.ai/api/mcp/auth_callback"),
		"extra path":         redirect(claude + "/x"),
		"query":              redirect(claude + "?a=1"),
		"fragment":           redirect(claude + "#a"),
		"userinfo":           redirect("https://x@claude.ai/api/mcp/auth_callback"),
		"chatgpt no id":      redirect("https://chatgpt.com/connector/oauth/"),
		"chatgpt dots":       redirect("https://chatgpt.com/connector/oauth/.."),
		"chatgpt deeper":     redirect("https://chatgpt.com/connector/oauth/a/b"),
		"chatgpt long":       redirect("https://chatgpt.com/connector/oauth/" + strings.Repeat("a", 129)),
		"https loopback":     redirect("https://localhost/callback"),
		"loopback lookalike": redirect("http://localhost.evil.example.com/callback"),
		"loopback userinfo":  redirect("http://localhost@evil.example.com/callback"),
		"ipv6 loopback":      redirect("http://[::1]/callback"),
		"loopback query":     redirect("http://localhost/callback?x=1"),
		"loopback dot path":  redirect("http://localhost/a/../callback"),
		"loopback bad port":  redirect("http://localhost:99999/callback"),
		"custom scheme":      redirect("cursor://callback"),
		"one of two bad":     `{"redirect_uris":["` + claude + `","https://evil.example.com/"]}`,
		"none":               `{"redirect_uris":[]}`,
		"too many":           `{"redirect_uris":[` + strings.Repeat(`"`+claude+`",`, 10) + `"` + claude + `"]}`,
		"secret auth":        `{"redirect_uris":["` + claude + `"],"token_endpoint_auth_method":"client_secret_post"}`,
		"other grant":        `{"redirect_uris":["` + claude + `"],"grant_types":["client_credentials"]}`,
		"implicit":           `{"redirect_uris":["` + claude + `"],"response_types":["token"]}`,
		"not JSON":           `nope`,
		"too large":          `{"redirect_uris":["` + claude + `"],"x":"` + strings.Repeat("a", 5000) + `"}`,
	} {
		res, out := w.registerRaw(body, "")
		if res.StatusCode != 400 || decode(t, out)["error"] == nil {
			t.Errorf("%s: %d %s", name, res.StatusCode, out)
		}
		w.later(time.Hour)
	}
	// A form post, which another site's page can send, is refused.
	res, _ := w.do(req{method: "POST", path: oauth.RegisterPath, body: redirect(claude), contentType: "text/plain", origin: "https://evil.example.com"})
	if res.StatusCode != 400 {
		t.Errorf("text/plain: %d", res.StatusCode)
	}
	if n := w.count(`SELECT count(*) FROM oauth_clients`); n != 0 {
		t.Errorf("%d clients stored", n)
	}
}

func TestRegisterIsLimitedAndUnusedClientsArePruned(t *testing.T) {
	w := newWorld(t, true)
	used := w.register("used", claude)
	w.allowClient(used, w.owner, w.org, claude, false)
	unused := w.register("unused", claude)
	ok := 0
	for range 40 {
		res, _ := w.registerRaw(`{"redirect_uris":["`+claude+`"]}`, "192.0.2.1")
		if res.StatusCode == 201 {
			ok++
		} else if res.StatusCode != 429 {
			t.Fatalf("status %d", res.StatusCode)
		}
	}
	if ok != 30 {
		t.Errorf("%d registrations from one address in an hour", ok)
	}
	w.later(8 * 24 * time.Hour)
	w.register("new", claude)
	if n := w.count(`SELECT count(*) FROM oauth_clients WHERE id = $1`, unused); n != 0 {
		t.Error("an unused client was kept for over a week")
	}
	if n := w.count(`SELECT count(*) FROM oauth_clients`); n != 2 {
		t.Errorf("%d clients, want the used one and the new one", n)
	}
}

func TestFullFlow(t *testing.T) {
	for _, redirect := range []string{claude, chatgpt, "https://chatgpt.com/connector/oauth/abc123", loopback} {
		w := newWorld(t, true)
		client := w.register("Claude", redirect)
		verifier, challenge := pkce()
		v := authValues(client, redirect, challenge)
		res, body := w.authorize(w.owner, v)
		origin := redirect[:strings.Index(redirect[8:], "/")+8]
		if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Security-Policy"), "form-action 'self' "+origin+";") {
			t.Fatalf("%s: consent page %d %q", redirect, res.StatusCode, res.Header.Get("Content-Security-Policy"))
		}
		for _, want := range []string{"testapp", "owner@example.com", "Claude", origin[strings.Index(origin, "//")+2:], "Acme", `name="allow_write"`, "Only continue if you started this"} {
			if !strings.Contains(body, want) {
				t.Errorf("consent page lacks %q", want)
			}
		}
		for _, not := range []string{"Other Co", "Demo Co", "checked", "<script", "onclick", "style="} {
			if strings.Contains(body, not) {
				t.Errorf("consent page has %q", not)
			}
		}
		v.Set("decision", "allow")
		v.Set("org_id", w.org.String())
		res, _ = w.consent(w.owner, v)
		_, q := location(t, res)
		c := connection{client, redirect, q.Get("code"), verifier}
		first := w.exchange(c)
		grant, err := w.use(first.access)
		if err != nil || grant.UserID != w.owner || grant.OrgID != w.org || grant.CanWrite {
			t.Fatalf("grant %+v %v", grant, err)
		}
		second := w.refresh(c, first.refresh)
		if second.status != 200 || second.access == first.access || second.refresh == first.refresh {
			t.Fatalf("refresh: %d %s", second.status, second.err)
		}
		if _, err := w.use(second.access); err != nil {
			t.Fatal(err)
		}
		// Nothing secret is stored as it is.
		for _, s := range []string{c.code, first.access, first.refresh} {
			if w.count(`SELECT count(*) FROM oauth_tokens WHERE token_hash = $1`, s) != 0 {
				t.Error("a token is stored in the clear")
			}
		}
		for prefix, s := range map[string]string{"testappac_": c.code, "testappat_": first.access, "testapprt_": first.refresh} {
			if !strings.HasPrefix(s, prefix) {
				t.Errorf("want prefix %s", prefix)
			}
		}
		if !w.store.Owns(first.access) || w.store.Owns("testapp_x") || w.store.Owns(first.refresh) {
			t.Error("Owns")
		}
	}
}

func TestWriteIsOnlyWhatWasTicked(t *testing.T) {
	w := newWorld(t, true)
	for _, write := range []bool{false, true} {
		g, err := w.use(w.exchange(w.allow(w.owner, w.org, claude, write)).access)
		if err != nil || g.CanWrite != write {
			t.Errorf("write=%v: %+v %v", write, g, err)
		}
	}
}

func TestLoopbackPortIsFreeAndNothingElse(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("cli", "http://localhost/callback")
	_, challenge := pkce()
	if res, _ := w.authorize(w.owner, authValues(client, "http://localhost:61234/callback", challenge)); res.StatusCode != 200 {
		t.Errorf("another port: %d", res.StatusCode)
	}
	for _, uri := range []string{"http://127.0.0.1:61234/callback", "http://localhost:61234/other", "http://localhost:61234/callback/", "https://localhost:61234/callback"} {
		res, _ := w.authorize(w.owner, authValues(client, uri, challenge))
		if res.StatusCode != 400 || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d %s", uri, res.StatusCode, res.Header.Get("Location"))
		}
	}
	// A fixed redirect has no free port.
	fixed := w.register("c", claude)
	if res, _ := w.authorize(w.owner, authValues(fixed, "https://claude.ai:444/api/mcp/auth_callback", challenge)); res.StatusCode != 400 {
		t.Errorf("another port on claude.ai: %d", res.StatusCode)
	}
}

func TestBadClientOrRedirectNeverRedirects(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	good := authValues(client, claude, challenge)
	for name, change := range map[string]func(url.Values){
		"no client":         func(v url.Values) { v.Del("client_id") },
		"unknown client":    func(v url.Values) { v.Set("client_id", uuid.NewString()) },
		"junk client":       func(v url.Values) { v.Set("client_id", "junk") },
		"two clients":       func(v url.Values) { v.Add("client_id", uuid.NewString()) },
		"no redirect":       func(v url.Values) { v.Del("redirect_uri") },
		"unregistered":      func(v url.Values) { v.Set("redirect_uri", chatgpt) },
		"evil redirect":     func(v url.Values) { v.Set("redirect_uri", "https://evil.example.com/cb") },
		"two redirects":     func(v url.Values) { v.Add("redirect_uri", claude) },
		"very long request": func(v url.Values) { v.Set("state", strings.Repeat("a", 2500)) },
	} {
		v := clone(good)
		change(v)
		for _, user := range []uuid.UUID{w.owner, uuid.Nil} {
			res, _ := w.authorize(user, v)
			if res.StatusCode != 400 || res.Header.Get("Location") != "" || len(res.Header.Values("Set-Cookie")) != 0 {
				t.Errorf("%s GET: %d %s", name, res.StatusCode, res.Header.Get("Location"))
			}
		}
		v.Set("decision", "allow")
		v.Set("org_id", w.org.String())
		res, _ := w.consent(w.owner, v)
		if res.StatusCode != 400 || res.Header.Get("Location") != "" {
			t.Errorf("%s POST: %d %s", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants", n)
	}
}

func TestOtherAuthorizeErrorsRedirect(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	good := authValues(client, claude, challenge)
	for name, c := range map[string]struct {
		change func(url.Values)
		want   string
	}{
		"no response type": {func(v url.Values) { v.Del("response_type") }, "unsupported_response_type"},
		"implicit":         {func(v url.Values) { v.Set("response_type", "token") }, "unsupported_response_type"},
		"no challenge":     {func(v url.Values) { v.Del("code_challenge") }, "invalid_request"},
		"short challenge":  {func(v url.Values) { v.Set("code_challenge", "abc") }, "invalid_request"},
		"no method":        {func(v url.Values) { v.Del("code_challenge_method") }, "invalid_request"},
		"plain":            {func(v url.Values) { v.Set("code_challenge_method", "plain") }, "invalid_request"},
		"wrong resource":   {func(v url.Values) { v.Set("resource", "https://evil.example.com/mcp") }, "invalid_target"},
		"two states":       {func(v url.Values) { v.Add("state", "x") }, "invalid_request"},
	} {
		v := clone(good)
		c.change(v)
		res, _ := w.authorize(w.owner, v)
		to, q := location(t, res)
		if res.StatusCode != 303 || to != claude || q.Get("error") != c.want || q.Get("iss") != base || q.Get("code") != "" {
			t.Errorf("%s: %d %s %v", name, res.StatusCode, to, q)
		}
		v.Set("decision", "allow")
		v.Set("org_id", w.org.String())
		if res, _ := w.consent(w.owner, v); res.StatusCode != 303 {
			t.Errorf("%s POST: %d", name, res.StatusCode)
		}
	}
	// resource is optional.
	v := clone(good)
	v.Del("resource")
	if res, _ := w.authorize(w.owner, v); res.StatusCode != 200 {
		t.Errorf("no resource: %d", res.StatusCode)
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants", n)
	}
}

func TestSignedOutGoesToLoginAndBack(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)
	res, _ := w.authorize(uuid.Nil, v)
	if res.StatusCode != 303 || res.Header.Get("Location") != "/login" {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Location"))
	}
	c := res.Cookies()[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 600 {
		t.Errorf("cookie %+v", c)
	}
	res, body := w.do(req{method: "GET", path: "/after", cookie: c.Name + "=" + c.Value})
	back, err := url.Parse(body)
	if err != nil || back.Path != oauth.AuthorizePath || back.Host != "" || back.Query().Get("client_id") != client || back.Query().Get("state") != stateSample {
		t.Fatalf("AfterLogin: %q", body)
	}
	if cleared := res.Cookies(); len(cleared) != 1 || cleared[0].Value != "" {
		t.Error("the cookie was not cleared")
	}
	for _, cookie := range []string{"", c.Name + "=!!!", c.Name + "=" + base64.RawURLEncoding.EncodeToString([]byte("//evil.example.com"))} {
		_, body := w.do(req{method: "GET", path: "/after", cookie: cookie})
		if body != "/home" && !strings.HasPrefix(body, oauth.AuthorizePath+"?") {
			t.Errorf("%q: %q", cookie, body)
		}
	}
	v.Set("decision", "allow")
	v.Set("org_id", w.org.String())
	if res, _ := w.consent(uuid.Nil, v); res.StatusCode != 401 {
		t.Errorf("signed-out POST: %d", res.StatusCode)
	}
}

func TestCancelAndLogOut(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)
	v.Set("decision", "cancel")
	res, _ := w.consent(w.owner, v)
	to, q := location(t, res)
	if res.StatusCode != 303 || to != claude || q.Get("error") != "access_denied" || q.Get("iss") != base || q.Get("state") != stateSample {
		t.Errorf("cancel: %d %s %v", res.StatusCode, to, q)
	}
	v.Set("decision", "logout")
	res, _ = w.consent(w.owner, v)
	if res.StatusCode != 303 || res.Header.Get("Location") != "/login" || res.Header.Get("X-Logged-Out") != "yes" || len(res.Cookies()) != 1 {
		t.Errorf("log out: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	v.Set("decision", "")
	if res, _ = w.consent(w.owner, v); res.StatusCode != 400 {
		t.Errorf("no decision: %d", res.StatusCode)
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants", n)
	}
}

func TestOnlyOwnersAndNeverDemo(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)
	for name, user := range map[string]uuid.UUID{"member": w.member, "demo": w.demo} {
		res, body := w.authorize(user, v)
		if res.StatusCode != 403 || strings.Contains(body, `value="allow"`) || !strings.Contains(body, `value="cancel"`) {
			t.Errorf("%s GET: %d %s", name, res.StatusCode, body)
		}
		for _, org := range []uuid.UUID{w.org, w.demoOrg} {
			p := clone(v)
			p.Set("decision", "allow")
			p.Set("org_id", org.String())
			if res, _ := w.consent(user, p); res.StatusCode != 403 {
				t.Errorf("%s POST: %d", name, res.StatusCode)
			}
		}
	}
	// An owner can't pick an org that is not theirs, or one they only belong to.
	w.join(w.owner, w.org2, "member")
	w.join(w.owner, w.demoOrg, "owner")
	for name, org := range map[string]string{"member of": w.org2.String(), "demo org": w.demoOrg.String(), "unknown": uuid.NewString(), "junk": "x", "none": ""} {
		p := clone(v)
		p.Set("decision", "allow")
		p.Set("org_id", org)
		if res, _ := w.consent(w.owner, p); res.StatusCode != 403 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants", n)
	}
}

func TestConsentNeedsSameOrigin(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)
	v.Set("decision", "allow")
	v.Set("org_id", w.org.String())
	for _, origin := range []string{"none", "https://evil.example.com", "null"} {
		res, _ := w.do(req{method: "POST", path: oauth.AuthorizePath, body: v.Encode(), contentType: formType, user: w.owner, origin: origin})
		if res.StatusCode != 403 {
			t.Errorf("%s: %d", origin, res.StatusCode)
		}
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants", n)
	}
}

// The buttons are read from the body, never the query string.
func TestDecisionComesFromTheBody(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	body := authValues(client, claude, challenge).Encode()
	res, _ := w.do(req{method: "POST", path: oauth.AuthorizePath + "?decision=allow&allow_write=1&org_id=" + w.org.String(),
		body: body, contentType: formType, user: w.owner})
	if res.StatusCode != 400 || w.count(`SELECT count(*) FROM oauth_grants`) != 0 {
		t.Errorf("%d", res.StatusCode)
	}
}

func TestClientNameIsCleanedAndEscaped(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("<img src=x>\u202e\n"+strings.Repeat("a", 300), claude)
	var name string
	if err := w.db.QueryRow(`SELECT name FROM oauth_clients WHERE id = $1`, client).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if len([]rune(name)) > 100 || strings.ContainsAny(name, "\n\u202e") {
		t.Errorf("name %q", name)
	}
	_, challenge := pkce()
	_, body := w.authorize(w.owner, authValues(client, claude, challenge))
	if strings.Contains(body, "<img") || !strings.Contains(body, "&lt;img") {
		t.Error("the name is not escaped")
	}
}

func TestBadCodeExchanges(t *testing.T) {
	w := newWorld(t, true)
	c := w.allow(w.owner, w.org, claude, true)
	other := w.register("other", claude)
	for name, x := range map[string]struct {
		change func(url.Values)
		status int
		want   string
	}{
		"no verifier":     {func(v url.Values) { v.Del("code_verifier") }, 400, "invalid_request"},
		"wrong verifier":  {func(v url.Values) { verifier, _ := pkce(); v.Set("code_verifier", verifier) }, 400, "invalid_grant"},
		"short verifier":  {func(v url.Values) { v.Set("code_verifier", "a") }, 400, "invalid_grant"},
		"another client":  {func(v url.Values) { v.Set("client_id", other) }, 400, "invalid_grant"},
		"unknown client":  {func(v url.Values) { v.Set("client_id", uuid.NewString()) }, 401, "invalid_client"},
		"another uri":     {func(v url.Values) { v.Set("redirect_uri", chatgpt) }, 400, "invalid_grant"},
		"no uri":          {func(v url.Values) { v.Del("redirect_uri") }, 400, "invalid_request"},
		"wrong resource":  {func(v url.Values) { v.Set("resource", base+"/other") }, 400, "invalid_target"},
		"unknown code":    {func(v url.Values) { v.Set("code", "testappac_nope") }, 400, "invalid_grant"},
		"two codes":       {func(v url.Values) { v.Add("code", "x") }, 400, "invalid_request"},
		"password grant":  {func(v url.Values) { v.Set("grant_type", "password") }, 400, "unsupported_grant_type"},
		"no grant type":   {func(v url.Values) { v.Del("grant_type") }, 400, "invalid_request"},
		"code as refresh": {func(v url.Values) { v.Set("grant_type", "refresh_token"); v.Set("refresh_token", c.code) }, 400, "invalid_grant"},
	} {
		v := c.codeForm()
		x.change(v)
		if p := w.token(v); p.status != x.status || p.err != x.want {
			t.Errorf("%s: %d %s", name, p.status, p.err)
		}
	}
	// JSON is not how this endpoint is spoken to.
	res, _ := w.do(req{method: "POST", path: oauth.TokenPath, body: `{}`, contentType: "application/json", origin: "none"})
	if res.StatusCode != 400 {
		t.Errorf("JSON: %d", res.StatusCode)
	}
	// None of that used the code up.
	w.exchange(c)
}

func TestExpiredCode(t *testing.T) {
	w := newWorld(t, true)
	c := w.allow(w.owner, w.org, claude, false)
	w.later(oauth.CodeLifetime)
	if p := w.token(c.codeForm()); p.err != "invalid_grant" {
		t.Errorf("%d %s", p.status, p.err)
	}
}

func TestReusedCodeEndsTheGrant(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	if p := w.token(c.codeForm()); p.err != "invalid_grant" {
		t.Errorf("%d %s", p.status, p.err)
	}
	w.dead("after a reused code", first.access)
	if p := w.refresh(c, first.refresh); p.err != "invalid_grant" {
		t.Errorf("refresh: %d %s", p.status, p.err)
	}
}

func TestOneWinnerOfConcurrentExchanges(t *testing.T) {
	w := newWorld(t, true)
	c := w.allow(w.owner, w.org, claude, false)
	form := c.codeForm().Encode()
	status := make(chan int, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _ := w.do(req{method: "POST", path: oauth.TokenPath, body: form, contentType: formType, origin: "none"})
			status <- res.StatusCode
		}()
	}
	wg.Wait()
	close(status)
	won := 0
	for s := range status {
		if s == 200 {
			won++
		}
	}
	if won != 1 {
		t.Errorf("%d exchanges won", won)
	}
}

func TestRefreshReuse(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	second := w.refresh(c, first.refresh)
	// A retry just after gets a new pair.
	w.later(oauth.RetryWindow)
	retry := w.refresh(c, first.refresh)
	if retry.status != 200 {
		t.Fatalf("retry: %d %s", retry.status, retry.err)
	}
	if _, err := w.use(second.access); err != nil {
		t.Error(err)
	}
	w.later(time.Second)
	if p := w.refresh(c, first.refresh); p.err != "invalid_grant" {
		t.Errorf("late reuse: %d %s", p.status, p.err)
	}
	w.dead("after a reused refresh token", second.access)
	if p := w.refresh(c, second.refresh); p.err != "invalid_grant" {
		t.Errorf("the family lives on: %d %s", p.status, p.err)
	}
}

func TestRefreshRefusals(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	other := c
	other.client = w.register("other", claude)
	if p := w.refresh(other, first.refresh); p.err != "invalid_grant" {
		t.Errorf("another client: %d %s", p.status, p.err)
	}
	if p := w.refresh(c, first.access); p.err != "invalid_grant" {
		t.Errorf("access as refresh: %d %s", p.status, p.err)
	}
	if _, err := w.use(first.refresh); !errors.Is(err, apikey.ErrNoToken) {
		t.Errorf("refresh as access: %v", err)
	}
	// Idle for 60 days.
	w.later(oauth.RefreshLifetime - time.Second)
	second := w.refresh(c, first.refresh)
	if second.status != 200 {
		t.Fatalf("day 59: %d %s", second.status, second.err)
	}
	w.later(oauth.RefreshLifetime)
	if p := w.refresh(c, second.refresh); p.err != "invalid_grant" {
		t.Errorf("idle: %d %s", p.status, p.err)
	}
}

func TestFailedExchangesAreLimited(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	next := first
	for range 20 {
		if next = w.refresh(c, next.refresh); next.status != 200 {
			t.Fatalf("good refresh: %d", next.status)
		}
	}
	bad := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"nope"}, "client_id": {c.client}}
	for i := range 100 {
		if p := w.token(bad); p.status != 400 {
			t.Fatalf("try %d: %d", i, p.status)
		}
	}
	if p := w.token(bad); p.status != 429 {
		t.Errorf("a bad token after the limit: %d", p.status)
	}
	// Everyone on one of these clients shares its addresses, so a good token
	// still works.
	if next = w.refresh(c, next.refresh); next.status != 200 {
		t.Errorf("a good token after the limit: %d %s", next.status, next.err)
	}
	w.later(5 * time.Minute)
	if p := w.token(bad); p.status != 400 {
		t.Errorf("after the window: %d %s", p.status, p.err)
	}
}

func TestAccessTokens(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	if _, err := w.use("testappat_unknown"); !errors.Is(err, apikey.ErrNoToken) || errors.Is(err, oauth.ErrExpired) {
		t.Errorf("unknown: %v", err)
	}
	g, err := w.use(first.access)
	if err != nil || g.LastUsedAt == nil {
		t.Fatalf("%+v %v", g, err)
	}
	used := *g.LastUsedAt
	w.later(time.Minute)
	if g, _ = w.use(first.access); !g.LastUsedAt.Equal(used) {
		t.Error("last_used_at written on every call")
	}
	w.later(oauth.AccessLifetime)
	w.dead("after an hour", first.access)
	// Still known as dead, not unknown, once new ones are issued.
	w.refresh(c, first.refresh)
	w.dead("after a refresh", first.access)
}

func TestWhatEndsAGrant(t *testing.T) {
	for name, end := range map[string]func(*world){
		"removed": func(w *world) { w.exec(`DELETE FROM memberships WHERE user_id = $1`, w.owner) },
		// With no trigger here, the check on each use still refuses them. The
		// apps' migrations revoke as well.
		"demoted":          func(w *world) { w.exec(`UPDATE memberships SET role = 'member' WHERE user_id = $1`, w.owner) },
		"password changed": func(w *world) { w.exec(`UPDATE users SET password_hash = 'i' WHERE id = $1`, w.owner) },
		"signed out everywhere": func(w *world) {
			tx, err := w.db.Begin()
			if err != nil {
				w.t.Fatal(err)
			}
			if err := w.store.RevokeUser(context.Background(), tx, w.owner); err != nil {
				w.t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				w.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, true)
			c, first := w.connected()
			pending := w.allowClient(c.client, w.owner, w.org, claude, false)
			end(w)
			if _, err := w.use(first.access); !errors.Is(err, apikey.ErrNoToken) {
				t.Errorf("access: %v", err)
			}
			if p := w.refresh(c, first.refresh); p.err != "invalid_grant" {
				t.Errorf("refresh: %d %s", p.status, p.err)
			}
			if p := w.token(pending.codeForm()); p.err != "invalid_grant" {
				t.Errorf("pending code: %d %s", p.status, p.err)
			}
		})
	}
}

func TestEmailOnConnect(t *testing.T) {
	w := newWorld(t, true)
	c := w.allow(w.owner, w.org, claude, true)
	w.tasks.Wait()
	if len(w.mail.sent) != 0 {
		t.Fatal("mail before the app connected")
	}
	first := w.exchange(c)
	w.refresh(c, first.refresh)
	w.tasks.Wait()
	if len(w.mail.sent) != 1 {
		t.Fatalf("%d mails", len(w.mail.sent))
	}
	m := w.mail.sent[0]
	if m.To != "owner@example.com" || !strings.Contains(m.Subject, "testapp") || !strings.Contains(m.Text, "claude.ai") || !strings.Contains(m.Text, "read and change") {
		t.Errorf("mail %+v", m)
	}
}

func TestSettingsSectionAndDisconnect(t *testing.T) {
	w := newWorld(t, true)
	w.exec(`INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')`, w.member, w.org2)
	_, mine := w.connected()
	theirs := w.exchange(w.allow(w.member, w.org2, chatgpt, false))
	w.allow(w.owner, w.org, loopback, false) // allowed but never connected
	section := func(user, org uuid.UUID) string {
		_, body := w.do(req{method: "GET", path: "/section", user: user, org: org})
		return body
	}
	body := section(w.owner, w.org)
	for _, want := range []string{base + "/mcp", "claude.ai", "owner@example.com", "Disconnect", "read and change"} {
		if !strings.Contains(body, want) {
			t.Errorf("section lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "chatgpt.com") || strings.Contains(body, "localhost") {
		t.Errorf("another org's grant, or one never used, is listed: %s", body)
	}
	if section(w.member, w.org) != "none" || section(w.demo, w.demoOrg) != "none" {
		t.Error("a member or the demo account sees the section")
	}
	var id, theirID string
	if err := w.db.QueryRow(`SELECT id FROM oauth_grants WHERE org_id = $1 AND redirect_host = 'claude.ai'`, w.org).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := w.db.QueryRow(`SELECT id FROM oauth_grants WHERE org_id = $1`, w.org2).Scan(&theirID); err != nil {
		t.Fatal(err)
	}
	revoke := func(id, origin string, user, org uuid.UUID) int {
		res, _ := w.do(req{method: "POST", path: oauth.RevokePath + "/" + id + "/revoke", user: user, org: org, origin: origin})
		return res.StatusCode
	}
	for name, c := range map[string]struct {
		got, want int
	}{
		"member":     {revoke(id, "", w.member, w.org), 403},
		"demo":       {revoke(id, "", w.demo, w.demoOrg), 403},
		"signed out": {revoke(id, "", uuid.Nil, uuid.Nil), 403},
		"other org":  {revoke(theirID, "", w.owner, w.org), 404},
		"junk id":    {revoke("x", "", w.owner, w.org), 404},
		"cross site": {revoke(id, "https://evil.example.com", w.owner, w.org), 403},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", name, c.got, c.want)
		}
	}
	if _, err := w.use(mine.access); err != nil {
		t.Fatal("a refused disconnect worked: ", err)
	}
	// An owner can disconnect another owner's app in the same org.
	w.exec(`INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')`, w.owner, w.org2)
	if got := revoke(theirID, "", w.owner, w.org2); got != 303 {
		t.Errorf("another owner's: %d", got)
	}
	w.dead("disconnected", theirs.access)
	if got := revoke(id, "", w.owner, w.org); got != 303 {
		t.Errorf("own: %d", got)
	}
	w.dead("disconnected", mine.access)
	if strings.Contains(section(w.owner, w.org), "Disconnect") {
		t.Error("a disconnected app is still listed")
	}
}

// An app with no orgs: a grant belongs to its user.
func TestWithoutOrgs(t *testing.T) {
	w := newWorld(t, false)
	c := w.allow(w.owner, uuid.Nil, claude, true)
	first := w.exchange(c)
	g, err := w.use(first.access)
	if err != nil || g.UserID != w.owner || g.OrgID != uuid.Nil || !g.CanWrite {
		t.Fatalf("%+v %v", g, err)
	}
	if p := w.refresh(c, first.refresh); p.status != 200 {
		t.Fatalf("refresh: %d %s", p.status, p.err)
	}
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)
	if res, _ := w.authorize(w.demo, v); res.StatusCode != 403 {
		t.Errorf("demo GET: %d", res.StatusCode)
	}
	v.Set("decision", "allow")
	if res, _ := w.consent(w.demo, v); res.StatusCode != 403 {
		t.Errorf("demo POST: %d", res.StatusCode)
	}
	theirs := w.exchange(w.allow(w.other, uuid.Nil, chatgpt, false))
	_, body := w.do(req{method: "GET", path: "/section", user: w.owner})
	if !strings.Contains(body, "claude.ai") || strings.Contains(body, "chatgpt.com") {
		t.Errorf("section: %s", body)
	}
	var id string
	if err := w.db.QueryRow(`SELECT id FROM oauth_grants WHERE user_id = $1`, w.other).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if res, _ := w.do(req{method: "POST", path: oauth.RevokePath + "/" + id + "/revoke", user: w.owner}); res.StatusCode != 404 {
		t.Errorf("another user's grant: %d", res.StatusCode)
	}
	if _, err := w.use(theirs.access); err != nil {
		t.Error(err)
	}
	w.exec(`UPDATE users SET password_hash = 'i' WHERE id = $1`, w.owner)
	w.dead("password changed", first.access)
}

func TestOneRetryPerSpentRefreshToken(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	second := w.refresh(c, first.refresh)
	retry := w.refresh(c, first.refresh)
	if second.status != 200 || retry.status != 200 {
		t.Fatalf("refresh and one retry: %d %d", second.status, retry.status)
	}
	if p := w.refresh(c, first.refresh); p.err != "invalid_grant" {
		t.Errorf("a second retry: %d %s", p.status, p.err)
	}
	w.dead("after a second retry", retry.access)
	if p := w.refresh(c, retry.refresh); p.err != "invalid_grant" {
		t.Errorf("the family lives on: %d %s", p.status, p.err)
	}
}

func TestConcurrentRefreshesGiveAtMostTwoPairs(t *testing.T) {
	w := newWorld(t, true)
	c, first := w.connected()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p := w.refresh(c, first.refresh); p.status == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok > 2 {
		t.Errorf("%d pairs from one refresh token", ok)
	}
	if n := w.count(`SELECT count(*) FROM oauth_tokens WHERE kind = 'refresh'`); n > 3 {
		t.Errorf("%d refresh tokens stored", n)
	}
}

func TestOversizedBodiesAreRefused(t *testing.T) {
	w := newWorld(t, true)
	c := w.allow(w.owner, w.org, claude, false)
	form := c.codeForm()
	form.Set("padding", strings.Repeat("a", 8<<10))
	if p := w.token(form); p.status != 413 {
		t.Errorf("token: %d", p.status)
	}
	_, challenge := pkce()
	v := authValues(c.client, claude, challenge)
	v.Set("decision", "allow")
	v.Set("org_id", w.org.String())
	v.Set("padding", strings.Repeat("a", 8<<10))
	if res, _ := w.consent(w.owner, v); res.StatusCode != 413 {
		t.Errorf("consent: %d", res.StatusCode)
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 1 {
		t.Errorf("%d grants", n)
	}
}

func TestSameRegistrationIsOneClient(t *testing.T) {
	w := newWorld(t, true)
	first := w.register("Claude", claude, chatgpt)
	if again := w.register("  Claude ", claude, chatgpt); again != first {
		t.Error("the same name and redirects made a second client")
	}
	for what, other := range map[string]string{
		"name": w.register("Claude2", claude, chatgpt), "redirects": w.register("Claude", claude),
	} {
		if other == first {
			t.Errorf("a different %s reused the client", what)
		}
	}
	if n := w.count(`SELECT count(*) FROM oauth_clients`); n != 3 {
		t.Errorf("%d clients", n)
	}
	// Registering again keeps an unused one from being pruned.
	w.later(6 * 24 * time.Hour)
	w.register("Claude", claude, chatgpt)
	w.later(2 * 24 * time.Hour)
	if again := w.register("Claude", claude, chatgpt); again != first {
		t.Error("a client registered two days ago was pruned")
	}
}

func TestUnusedClientsAreCapped(t *testing.T) {
	w := newWorld(t, true)
	used := w.register("used", claude)
	w.allowClient(used, w.owner, w.org, claude, false)
	w.exec(`INSERT INTO oauth_clients (name, redirect_uris, created_at)
		SELECT 'filler ' || n, '[]', $1::timestamptz + n * interval '1 second' FROM generate_series(1, $2::int) n`,
		w.clock(), oauth.MaxUnusedClients)
	w.later(time.Hour)
	added := w.register("new", claude)
	const unused = `SELECT count(*) FROM oauth_clients c WHERE NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = c.id)`
	if n := w.count(unused); n != oauth.MaxUnusedClients {
		t.Errorf("%d unused clients, cap %d", n, oauth.MaxUnusedClients)
	}
	if n := w.count(`SELECT count(*) FROM oauth_clients WHERE name = 'filler 1'`); n != 0 {
		t.Error("the oldest unused client was kept")
	}
	if n := w.count(`SELECT count(*) FROM oauth_clients WHERE id IN ($1, $2)`, used, added); n != 2 {
		t.Error("the used or the new client was dropped")
	}
}

// Between the consent post's first checks and the grant, the user can sign out,
// change their password or be demoted. The grant checks again under a lock.
func TestConsentChecksAgainWhenItGrants(t *testing.T) {
	try := func(t *testing.T, between func(w *world, id uuid.UUID) uuid.UUID) (*world, int) {
		w := newWorld(t, true)
		client := w.register("Claude", claude)
		_, challenge := pkce()
		v := authValues(client, claude, challenge)
		v.Set("decision", "allow")
		v.Set("org_id", w.org.String())
		calls := 0
		w.onSignedIn = func(id uuid.UUID) uuid.UUID {
			if calls++; calls == 2 {
				return between(w, id)
			}
			return id
		}
		res, _ := w.consent(w.owner, v)
		if calls != 2 {
			t.Errorf("the session was checked %d times", calls)
		}
		return w, res.StatusCode
	}
	grants := `SELECT count(*) FROM oauth_grants`
	t.Run("signed out", func(t *testing.T) {
		w, status := try(t, func(*world, uuid.UUID) uuid.UUID { return uuid.Nil })
		if status != 401 || w.count(grants) != 0 {
			t.Errorf("%d, %d grants", status, w.count(grants))
		}
	})
	t.Run("demoted", func(t *testing.T) {
		w, status := try(t, func(w *world, id uuid.UUID) uuid.UUID {
			w.exec(`UPDATE memberships SET role = 'member' WHERE user_id = $1`, id)
			return id
		})
		if status != 403 || w.count(grants) != 0 {
			t.Errorf("%d, %d grants", status, w.count(grants))
		}
	})
	t.Run("a password change waits for the grant", func(t *testing.T) {
		var blocked error
		w, status := try(t, func(w *world, id uuid.UUID) uuid.UUID {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			_, blocked = w.db.ExecContext(ctx, `UPDATE users SET password_hash = 'new' WHERE id = $1`, id)
			return id
		})
		if blocked == nil {
			t.Error("the user row was not locked")
		}
		if status != 303 || w.count(grants) != 1 {
			t.Errorf("%d, %d grants", status, w.count(grants))
		}
	})
}

// Sign out everywhere updates the user row, which the grant holds. With every
// other connection waiting on that row, the grant must still finish: it may not
// need a second one.
func TestConsentNeedsOnlyItsOwnConnection(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)
	v.Set("decision", "allow")
	v.Set("org_id", w.org.String())
	w.db.SetMaxOpenConns(2)
	updated := make(chan error, 1)
	calls := 0
	w.onSignedIn = func(id uuid.UUID) uuid.UUID {
		if calls++; calls == 2 {
			go func() {
				_, err := w.db.ExecContext(context.Background(), `UPDATE users SET password_hash = 'new' WHERE id = $1`, id)
				updated <- err
			}()
			time.Sleep(300 * time.Millisecond) // it takes the other connection and waits
		}
		return id
	}
	status := make(chan int, 1)
	go func() {
		res, _ := w.consent(w.owner, v)
		status <- res.StatusCode
	}()
	select {
	case got := <-status:
		if got != 303 {
			t.Errorf("consent: %d", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the consent post did not return")
	}
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
}
