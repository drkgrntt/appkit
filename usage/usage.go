// Package usage counts which pages and MCP tools are used: one counter per org,
// user, name and day (or per user, name and day). A name is a route pattern such
// as "GET /things/:id" or a tool's name, never a URL, so no record id, query,
// content, address or browser is kept.
//
// Counting only touches memory. A background goroutine writes the counters every
// FlushEvery, and Close writes what is left; a process that dies without Close
// loses at most that much. Days are UTC.
//
// With Options.Orgs it expects:
//
//	CREATE TABLE usage_counts (
//	    org_id uuid NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
//	    user_id uuid REFERENCES users (id) ON DELETE CASCADE, -- null: a token with no known maker
//	    day date NOT NULL,
//	    kind text NOT NULL CHECK (kind IN ('page', 'tool')),
//	    name text NOT NULL CHECK (length(name) <= 200),
//	    count bigint NOT NULL,
//	    UNIQUE NULLS NOT DISTINCT (org_id, day, user_id, kind, name));
//
// plus users (id, email) and memberships (user_id, org_id, role). Without it the
// table has no org_id, user_id is NOT NULL and the key is
// (user_id, day, kind, name).
//
// Prune is the one statement that spans orgs: it deletes by age alone.
package usage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apperr"
)

// The two kinds of thing counted.
const (
	Page = "page"
	Tool = "tool"
)

const (
	// KeepDays is how long a day's counts are kept.
	KeepDays = 365
	// DefaultDays is the window Read uses when none is asked for.
	DefaultDays = 30
	// MaxRows caps one Read.
	MaxRows = 1000

	maxName      = 200
	batch        = 1000
	flushTimeout = 10 * time.Second
)

// Options configures a Recorder. The zero value counts per user.
type Options struct {
	// Orgs counts per org and user.
	Orgs bool
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// FlushEvery is how often counters are written; zero is a minute.
	FlushEvery time.Duration
	// MaxKeys bounds the counters held in memory; zero is 10000. When full, new
	// counters are dropped until the next write.
	MaxKeys int
}

// Who is who did it. Org is ignored without Options.Orgs. A zero User is an
// org's token with no known maker.
type Who struct{ Org, User uuid.UUID }

type key struct {
	who             Who
	day, kind, name string
}

// Recorder buffers counts and writes them. A nil Recorder counts nothing.
type Recorder struct {
	db  *sql.DB
	opt Options

	mu      sync.Mutex
	counts  map[key]int64
	dropped int
	started bool
	closed  bool

	writing    sync.Mutex // one write at a time
	early      chan struct{}
	stop, done chan struct{}
}

// New returns a Recorder. Its goroutine starts with the first count.
func New(db *sql.DB, opt Options) *Recorder {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.FlushEvery <= 0 {
		opt.FlushEvery = time.Minute
	}
	if opt.MaxKeys <= 0 {
		opt.MaxKeys = 10000
	}
	return &Recorder{db: db, opt: opt, counts: map[key]int64{},
		early: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// Add counts one use. It never touches the database and never fails.
func (r *Recorder) Add(who Who, kind, name string) {
	if r == nil || name == "" || len(name) > maxName {
		return
	}
	if !r.opt.Orgs {
		who.Org = uuid.Nil
		if who.User == uuid.Nil {
			return
		}
	} else if who.Org == uuid.Nil {
		return
	}
	k := key{who, day(r.opt.Now()), kind, name}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.put(k, 1)
	if !r.started && !r.closed {
		r.started = true
		go r.loop()
	}
	if len(r.counts) >= r.opt.MaxKeys {
		select {
		case r.early <- struct{}{}:
		default:
		}
	}
}

// put adds n to a counter if there is room. r.mu is held.
func (r *Recorder) put(k key, n int64) {
	if _, ok := r.counts[k]; !ok && len(r.counts) >= r.opt.MaxKeys {
		r.dropped++
		return
	}
	r.counts[k] += n
}

func (r *Recorder) loop() {
	defer close(r.done)
	tick := time.NewTicker(r.opt.FlushEvery)
	defer tick.Stop()
	var pruned string
	early := r.early
	for {
		select {
		case <-r.stop:
			return
		case <-tick.C:
		case <-early:
		}
		// After a failed write a full buffer waits for the tick, so a database
		// that is down is not retried on every request.
		if r.pass(&pruned) {
			early = r.early
		} else {
			early = nil
		}
	}
}

// pass writes and prunes once. It reports whether the write worked. A panic here
// would otherwise take the whole app down: no request's recover covers it.
func (r *Recorder) pass(pruned *string) (wrote bool) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("usage counts panicked", "panic", p)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
	defer cancel()
	if err := r.Flush(ctx); err != nil {
		slog.Warn("usage counts not written; will retry", "error", err)
		return false
	}
	if today := day(r.opt.Now()); today != *pruned {
		if err := r.Prune(ctx); err != nil {
			slog.Warn("old usage counts not pruned", "error", err)
		} else {
			*pruned = today
		}
	}
	return true
}

// Flush writes what is buffered. What could not be written is kept for the next
// try, within MaxKeys. Counts for an org or user since deleted are dropped.
func (r *Recorder) Flush(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.writing.Lock()
	defer r.writing.Unlock()
	return r.flushLocked(ctx)
}

// flushIfIdle writes what is buffered unless a write is already going, so a
// report never waits behind one.
func (r *Recorder) flushIfIdle(ctx context.Context) error {
	if !r.writing.TryLock() {
		return nil
	}
	defer r.writing.Unlock()
	return r.flushLocked(ctx)
}

func (r *Recorder) flushLocked(ctx context.Context) error {
	r.mu.Lock()
	taken, dropped := r.counts, r.dropped
	r.counts, r.dropped = map[key]int64{}, 0
	r.mu.Unlock()
	if dropped > 0 {
		slog.Warn("usage counts dropped: too many counters", "dropped", dropped)
	}

	keys := make([]key, 0, len(taken))
	for k := range taken {
		keys = append(keys, k)
	}
	for start := 0; start < len(keys); start += batch {
		if err := r.write(ctx, keys[start:min(start+batch, len(keys))], taken); err != nil {
			r.mu.Lock()
			for _, k := range keys[start:] {
				r.put(k, taken[k])
			}
			r.mu.Unlock()
			return fmt.Errorf("write usage counts: %w", err)
		}
	}
	return nil
}

func (r *Recorder) write(ctx context.Context, keys []key, counts map[key]int64) error {
	n := len(keys)
	orgs, users, days := make([]string, n), make([]string, n), make([]string, n)
	kinds, names, sums := make([]string, n), make([]string, n), make([]int64, n)
	for i, k := range keys {
		orgs[i] = k.who.Org.String()
		if k.who.User != uuid.Nil {
			users[i] = k.who.User.String()
		}
		days[i], kinds[i], names[i], sums[i] = k.day, k.kind, k.name, counts[k]
	}
	if !r.opt.Orgs {
		_, err := r.db.ExecContext(ctx, `
			INSERT INTO usage_counts (user_id, day, kind, name, count)
			SELECT u.id, r.day::date, r.kind, r.name, r.n
			FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::bigint[]) AS r(user_id, day, kind, name, n)
			JOIN users u ON u.id = r.user_id::uuid
			ON CONFLICT (user_id, day, kind, name) DO UPDATE SET count = usage_counts.count + EXCLUDED.count`,
			users, days, kinds, names, sums)
		return err
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO usage_counts (org_id, user_id, day, kind, name, count)
		SELECT o.id, u.id, r.day::date, r.kind, r.name, r.n
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::bigint[]) AS r(org_id, user_id, day, kind, name, n)
		JOIN orgs o ON o.id = r.org_id::uuid
		LEFT JOIN users u ON u.id = NULLIF(r.user_id, '')::uuid
		WHERE r.user_id = '' OR u.id IS NOT NULL
		ON CONFLICT (org_id, day, user_id, kind, name) DO UPDATE SET count = usage_counts.count + EXCLUDED.count`,
		orgs, users, days, kinds, names, sums)
	return err
}

// Prune deletes counts older than KeepDays, whosever they are.
func (r *Recorder) Prune(ctx context.Context) error {
	oldest := day(r.opt.Now().UTC().AddDate(0, 0, -KeepDays))
	if _, err := r.db.ExecContext(ctx, `DELETE FROM usage_counts WHERE day < ($1::text)::date`, oldest); err != nil {
		return fmt.Errorf("prune usage counts: %w", err)
	}
	return nil
}

// Close stops the goroutine and writes what is left. Call it after the server
// has stopped and before the database closes. It is safe to call twice.
func (r *Recorder) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	first, started := !r.closed, r.started
	r.closed = true
	r.mu.Unlock()
	if first {
		close(r.stop)
		if started {
			select {
			case <-r.done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return r.Flush(ctx)
}

// Static files served by a route of their own are not pages.
var assets = map[string]bool{".js": true, ".css": true, ".json": true, ".webmanifest": true, ".map": true,
	".ico": true, ".png": true, ".svg": true, ".webp": true, ".woff2": true, ".txt": true, ".xml": true}

// Middleware counts a page once it has been served: a matched route, a status
// under 400, and who saying someone is signed in. Mount it before the routes and
// after the session middleware. Only patterns the app registered are stored.
func (r *Recorder) Middleware(who func(*fiber.Ctx) (Who, bool)) fiber.Handler {
	var once sync.Once
	var pages map[string]bool
	return func(c *fiber.Ctx) error {
		if err := c.Next(); err != nil {
			return err
		}
		if r == nil || c.Method() == fiber.MethodHead || c.Method() == fiber.MethodOptions ||
			c.Response().StatusCode() >= fiber.StatusBadRequest {
			return nil
		}
		w, ok := who(c)
		if !ok {
			return nil
		}
		once.Do(func() {
			pages = map[string]bool{}
			for _, route := range c.App().GetRoutes(true) { // true leaves out Use
				if !assets[path.Ext(route.Path)] {
					pages[route.Method+" "+route.Path] = true
				}
			}
		})
		route := c.Route()
		if name := route.Method + " " + route.Path; pages[name] {
			r.Add(w, Page, name)
		}
		return nil
	}
}

type ctxKey struct{}

type scope struct {
	r   *Recorder
	who Who
}

// Context lets CountTool and Read work further down: put it on an MCP request
// once its token is known to be good. A nil Recorder changes nothing.
func (r *Recorder) Context(ctx context.Context, who Who) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, scope{r, who})
}

// CountTool counts a call to a registered tool. Pass the tool's own name, never
// text from the client. It does nothing without Context.
func CountTool(ctx context.Context, name string) {
	if s, ok := ctx.Value(ctxKey{}).(scope); ok {
		s.r.Add(s.who, Tool, name)
	}
}

// Row is a total. Day is set when asked for by day. User is the member's email,
// empty without Options.Orgs, for a token with no known maker, and for someone
// no longer in the org.
type Row struct {
	Day   string `json:"day,omitempty"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	User  string `json:"user,omitempty"`
	Count int64  `json:"count"`
}

// Report is what Read returns, biggest first (newest day first by day).
type Report struct {
	Items   []Row `json:"items"`
	HasMore bool  `json:"has_more"`
}

var errNotOwner = apperr.Invalid("Only an owner of this org can read usage.")

// Read totals the last days days (DefaultDays if under 1, at most KeepDays) for
// the context's Who: with Options.Orgs the whole org, and only for an owner of
// it, checked now; otherwise that user's own.
func Read(ctx context.Context, days int, byDay bool) (Report, error) {
	out := Report{Items: []Row{}}
	s, ok := ctx.Value(ctxKey{}).(scope)
	if !ok {
		return out, errors.New("usage: nobody in the context")
	}
	r, who := s.r, s.who
	if r.opt.Orgs {
		if who.Org == uuid.Nil || who.User == uuid.Nil {
			return out, errNotOwner
		}
		var owner bool
		err := r.db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id = $1 AND org_id = $2 AND role = 'owner')`,
			who.User, who.Org).Scan(&owner)
		if err != nil {
			return out, fmt.Errorf("read usage: %w", err)
		}
		if !owner {
			return out, errNotOwner
		}
	} else if who.User == uuid.Nil {
		return out, errors.New("usage: no user in the context")
	}
	if days < 1 {
		days = DefaultDays
	}
	since := day(r.opt.Now().UTC().AddDate(0, 0, 1-min(days, KeepDays)))
	// So the report includes the last minute. A failure only makes it stale.
	if err := r.flushIfIdle(ctx); err != nil {
		slog.Warn("usage counts not written", "error", err)
	}

	var rows *sql.Rows
	var err error
	if r.opt.Orgs {
		rows, err = r.db.QueryContext(ctx, `
			SELECT COALESCE(CASE WHEN $3::boolean THEN c.day::text END, ''), c.kind, c.name, COALESCE(u.email, ''), SUM(c.count)::bigint
			FROM usage_counts c
			LEFT JOIN memberships m ON m.user_id = c.user_id AND m.org_id = c.org_id
			LEFT JOIN users u ON u.id = m.user_id
			WHERE c.org_id = $1 AND c.day >= ($2::text)::date
			GROUP BY 1, 2, 3, 4 ORDER BY 1 DESC, 5 DESC, 2, 3, 4 LIMIT $4`, who.Org, since, byDay, MaxRows+1)
	} else {
		rows, err = r.db.QueryContext(ctx, `
			SELECT COALESCE(CASE WHEN $3::boolean THEN day::text END, ''), kind, name, '', SUM(count)::bigint
			FROM usage_counts
			WHERE user_id = $1 AND day >= ($2::text)::date
			GROUP BY 1, 2, 3 ORDER BY 1 DESC, 5 DESC, 2, 3 LIMIT $4`, who.User, since, byDay, MaxRows+1)
	}
	if err != nil {
		return out, fmt.Errorf("read usage: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row Row
		if err := rows.Scan(&row.Day, &row.Kind, &row.Name, &row.User, &row.Count); err != nil {
			return out, fmt.Errorf("read usage: %w", err)
		}
		out.Items = append(out.Items, row)
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("read usage: %w", err)
	}
	if len(out.Items) > MaxRows {
		out.Items, out.HasMore = out.Items[:MaxRows], true
	}
	return out, nil
}
