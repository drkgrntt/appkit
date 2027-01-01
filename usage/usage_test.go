package usage_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/internal/pgtest"
	"github.com/drkgrntt/appkit/usage"
)

const base = `
CREATE TABLE orgs (id uuid PRIMARY KEY);
CREATE TABLE users (id uuid PRIMARY KEY, email text NOT NULL);
CREATE TABLE memberships (user_id uuid REFERENCES users ON DELETE CASCADE, org_id uuid REFERENCES orgs, role text NOT NULL);
`

const orgSchema = base + `
CREATE TABLE usage_counts (
	org_id uuid NOT NULL REFERENCES orgs ON DELETE CASCADE,
	user_id uuid REFERENCES users ON DELETE CASCADE,
	day date NOT NULL,
	kind text NOT NULL CHECK (kind IN ('page', 'tool')),
	name text NOT NULL CHECK (length(name) <= 200),
	count bigint NOT NULL,
	UNIQUE NULLS NOT DISTINCT (org_id, day, user_id, kind, name));`

const userSchema = base + `
CREATE TABLE usage_counts (
	user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
	day date NOT NULL,
	kind text NOT NULL CHECK (kind IN ('page', 'tool')),
	name text NOT NULL CHECK (length(name) <= 200),
	count bigint NOT NULL,
	PRIMARY KEY (user_id, day, kind, name));`

var today = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

type world struct {
	db                  *sql.DB
	r                   *usage.Recorder
	orgA, orgB          uuid.UUID
	ownerA, memberA, ob uuid.UUID
}

func setup(t *testing.T, opt usage.Options, schema string) world {
	t.Helper()
	w := world{db: pgtest.Open(t, schema), orgA: uuid.New(), orgB: uuid.New(), ownerA: uuid.New(), memberA: uuid.New(), ob: uuid.New()}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := w.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO orgs VALUES ($1), ($2)`, w.orgA, w.orgB)
	for _, u := range []struct {
		id, org     uuid.UUID
		email, role string
	}{{w.ownerA, w.orgA, "owner-a@example.test", "owner"}, {w.memberA, w.orgA, "member-a@example.test", "member"}, {w.ob, w.orgB, "owner-b@example.test", "owner"}} {
		exec(`INSERT INTO users VALUES ($1, $2)`, u.id, u.email)
		exec(`INSERT INTO memberships VALUES ($1, $2, $3)`, u.id, u.org, u.role)
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return today }
	}
	w.r = usage.New(w.db, opt)
	t.Cleanup(func() { w.r.Close(context.Background()) })
	return w
}

func total(t *testing.T, db *sql.DB, where string) (rows, sum int) {
	t.Helper()
	if err := db.QueryRow(`SELECT count(*), COALESCE(sum(count), 0) FROM usage_counts `+where).Scan(&rows, &sum); err != nil {
		t.Fatal(err)
	}
	return rows, sum
}

func (w world) flush(t *testing.T) {
	t.Helper()
	if err := w.r.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCountsAddUpPerOrgUserNameAndDay(t *testing.T) {
	now := today
	w := setup(t, usage.Options{Orgs: true, Now: func() time.Time { return now }}, orgSchema)
	a := usage.Who{Org: w.orgA, User: w.ownerA}
	w.r.Add(a, usage.Page, "GET /x/:id")
	w.r.Add(a, usage.Page, "GET /x/:id")
	if rows, _ := total(t, w.db, ""); rows != 0 {
		t.Fatalf("Add wrote synchronously: %d rows", rows)
	}
	w.flush(t)
	w.r.Add(a, usage.Page, "GET /x/:id")
	w.r.Add(a, usage.Tool, "list")
	w.r.Add(usage.Who{Org: w.orgA}, usage.Tool, "list") // a token with no known maker
	w.r.Add(usage.Who{Org: w.orgA}, usage.Tool, "list")
	w.flush(t)
	w.flush(t) // nothing left to write twice
	if rows, sum := total(t, w.db, ""); rows != 3 || sum != 6 {
		t.Fatalf("rows %d sum %d, want 3 and 6", rows, sum)
	}
	now = today.AddDate(0, 0, 1)
	w.r.Add(a, usage.Tool, "list")
	w.flush(t)
	if rows, _ := total(t, w.db, ""); rows != 4 {
		t.Fatalf("a new day should be a new row: %d", rows)
	}
}

func TestAddRefusesWhatItCannotAttribute(t *testing.T) {
	w := setup(t, usage.Options{Orgs: true}, orgSchema)
	w.r.Add(usage.Who{User: w.ownerA}, usage.Page, "GET /")
	w.r.Add(usage.Who{Org: w.orgA, User: w.ownerA}, usage.Page, strings.Repeat("x", 201))
	var none *usage.Recorder
	none.Add(usage.Who{Org: w.orgA}, usage.Page, "GET /")
	usage.CountTool(context.Background(), "list")
	w.flush(t)
	if rows, _ := total(t, w.db, ""); rows != 0 {
		t.Fatalf("%d rows, want none", rows)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	w := setup(t, usage.Options{Orgs: true, MaxKeys: 3, FlushEvery: time.Hour}, orgSchema)
	w.db.SetMaxOpenConns(2)
	// Hold the writer back so the buffer can fill.
	tx, err := w.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`LOCK TABLE usage_counts`); err != nil {
		t.Fatal(err)
	}
	a := usage.Who{Org: w.orgA, User: w.ownerA}
	start := time.Now()
	for i := range 1000 {
		w.r.Add(a, usage.Tool, strings.Repeat("t", i%100+1))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Add waited on the database: %s", d)
	}
	tx.Rollback()
	if err := w.r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	// An early flush may have taken one buffer's worth while Add ran.
	if rows, _ := total(t, w.db, ""); rows == 0 || rows > 6 {
		t.Fatalf("%d rows kept, want at most two buffers of 3", rows)
	}
}

func TestCloseFlushesAndTheTimerFlushes(t *testing.T) {
	w := setup(t, usage.Options{Orgs: true, FlushEvery: time.Hour}, orgSchema)
	w.r.Add(usage.Who{Org: w.orgA, User: w.ownerA}, usage.Tool, "list")
	if err := w.r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := w.r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rows, _ := total(t, w.db, ""); rows != 1 {
		t.Fatalf("Close did not flush: %d rows", rows)
	}

	quick := usage.New(w.db, usage.Options{Orgs: true, FlushEvery: 20 * time.Millisecond})
	defer quick.Close(context.Background())
	quick.Add(usage.Who{Org: w.orgB, User: w.ob}, usage.Tool, "list")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if rows, _ := total(t, w.db, ""); rows == 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the timer never flushed")
		}
	}
}

func TestAFailedFlushIsKeptAndADeletedOwnerIsDropped(t *testing.T) {
	w := setup(t, usage.Options{Orgs: true}, orgSchema)
	a := usage.Who{Org: w.orgA, User: w.memberA}
	w.r.Add(a, usage.Tool, "list")
	w.r.Add(usage.Who{Org: w.orgB, User: w.ob}, usage.Tool, "list")
	if _, err := w.db.Exec(`ALTER TABLE usage_counts RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if err := w.r.Flush(context.Background()); err == nil {
		t.Fatal("want an error")
	}
	if _, err := w.db.Exec(`ALTER TABLE away RENAME TO usage_counts; DELETE FROM users WHERE email = 'member-a@example.test'`); err != nil {
		t.Fatal(err)
	}
	w.flush(t)
	if rows, _ := total(t, w.db, ""); rows != 1 {
		t.Fatalf("%d rows, want org B's only", rows)
	}
}

func TestPruneDropsWhatIsOlderThanAYear(t *testing.T) {
	now := today.AddDate(-1, 0, -3)
	w := setup(t, usage.Options{Orgs: true, Now: func() time.Time { return now }}, orgSchema)
	a := usage.Who{Org: w.orgA, User: w.ownerA}
	w.r.Add(a, usage.Tool, "old")
	w.flush(t)
	now = today.AddDate(0, 0, -usage.KeepDays)
	w.r.Add(a, usage.Tool, "edge")
	w.flush(t)
	now = today
	if err := w.r.Prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rows, _ := total(t, w.db, "WHERE name = 'edge'"); rows != 1 {
		t.Fatal("the edge day should stay")
	}
	if rows, _ := total(t, w.db, ""); rows != 1 {
		t.Fatalf("%d rows, want 1", rows)
	}
}

func TestReportIsForAnOwnerAndOnlyTheirOrg(t *testing.T) {
	w := setup(t, usage.Options{Orgs: true}, orgSchema)
	w.r.Add(usage.Who{Org: w.orgA, User: w.memberA}, usage.Page, "GET /alpha")
	w.r.Add(usage.Who{Org: w.orgB, User: w.ob}, usage.Page, "GET /bravo")
	ask := func(who usage.Who, byDay bool) (usage.Report, error) {
		return usage.Read(w.r.Context(context.Background(), who), 0, byDay)
	}
	got, err := ask(usage.Who{Org: w.orgA, User: w.ownerA}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := usage.Row{Day: "2026-12-31", Kind: usage.Page, Name: "GET /alpha", User: "member-a@example.test", Count: 1}
	if len(got.Items) != 1 || got.Items[0] != want || got.HasMore {
		t.Fatalf("got %+v", got)
	}
	for name, who := range map[string]usage.Who{
		"a member":                {Org: w.orgA, User: w.memberA},
		"an owner of another org": {Org: w.orgA, User: w.ob},
		"a token with no maker":   {Org: w.orgA},
		"no org":                  {User: w.ownerA},
	} {
		if got, err := ask(who, false); err == nil || len(got.Items) != 0 {
			t.Errorf("%s read %+v, %v", name, got, err)
		}
	}
	if _, err := usage.Read(context.Background(), 30, false); err == nil {
		t.Error("a context with nothing in it was served")
	}
	// A removed member's counts stay, without their address.
	if _, err := w.db.Exec(`DELETE FROM memberships WHERE user_id = $1`, w.memberA); err != nil {
		t.Fatal(err)
	}
	got, err = ask(usage.Who{Org: w.orgA, User: w.ownerA}, false)
	if err != nil || len(got.Items) != 1 || got.Items[0].User != "" || got.Items[0].Day != "" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestPerUserModeShowsOnlyYourOwn(t *testing.T) {
	w := setup(t, usage.Options{}, userSchema)
	w.r.Add(usage.Who{User: w.ownerA}, usage.Tool, "mine")
	w.r.Add(usage.Who{User: w.ob}, usage.Tool, "theirs")
	w.r.Add(usage.Who{}, usage.Tool, "nobody")
	ctx := w.r.Context(context.Background(), usage.Who{User: w.ownerA})
	usage.CountTool(ctx, "mine")
	got, err := usage.Read(ctx, 30, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].Name != "mine" || got.Items[0].Count != 2 || got.Items[0].User != "" {
		t.Fatalf("got %+v", got)
	}
	if _, err := usage.Read(w.r.Context(context.Background(), usage.Who{}), 30, false); err == nil {
		t.Error("no user was served")
	}
}

func TestMiddlewareKeepsOnlyRoutePatterns(t *testing.T) {
	w := setup(t, usage.Options{Orgs: true}, orgSchema)
	app := fiber.New(fiber.Config{StrictRouting: true, CaseSensitive: true})
	app.Use(w.r.Middleware(func(c *fiber.Ctx) (usage.Who, bool) {
		return usage.Who{Org: w.orgA, User: w.ownerA}, c.Get("X-Signed-In") != ""
	}))
	ok := func(c *fiber.Ctx) error { return c.SendString("ok") }
	app.Use("/static", func(c *fiber.Ctx) error { return c.SendString("file") })
	app.Get("/", ok)
	app.Get("/things/:id", ok)
	app.Post("/things/:id", func(c *fiber.Ctx) error { return c.Redirect("/", 303) })
	app.Get("/app.js", ok)
	app.Get("/broken", func(c *fiber.Ctx) error { return c.SendStatus(500) })
	app.Get("/gone", func(*fiber.Ctx) error { return fiber.ErrNotFound })
	group := app.Group("/owner", func(c *fiber.Ctx) error {
		if c.Query("refuse") != "" {
			return c.Redirect("/", 303)
		}
		return c.Next()
	})
	group.Get("/page", ok)

	do := func(method, target string, signedIn bool) {
		t.Helper()
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("User-Agent", "SecretBrowser")
		if signedIn {
			req.Header.Set("X-Signed-In", "1")
		}
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	id := uuid.NewString()
	do(http.MethodGet, "/things/"+id+"?q=SecretQuery", true)
	do(http.MethodPost, "/things/SecretSlug", true)
	do(http.MethodHead, "/things/"+id, true)
	do(http.MethodGet, "/", false)
	do(http.MethodGet, "/nothing/"+id, true)
	do(http.MethodGet, "/gone", true)
	do(http.MethodGet, "/broken", true)
	do(http.MethodGet, "/static/a.css", true)
	do(http.MethodGet, "/app.js", true)
	do(http.MethodGet, "/owner/page?refuse=1", true)
	w.flush(t)

	rows, err := w.db.Query(`SELECT name FROM usage_counts ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if got, want := strings.Join(names, ", "), "GET /things/:id, POST /things/:id"; got != want {
		t.Fatalf("stored %q, want %q", got, want)
	}
}
