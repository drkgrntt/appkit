package httpx

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

// send runs one request from ip through app.
func send(t *testing.T, app *fiber.App, method, path, ip string, headers ...string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if ip != "" {
		req.Header.Set("CF-Connecting-IP", ip)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRateLimitCountsPerClientAndResets(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	app := fiber.New()
	app.Get("/", RateLimit(2, time.Minute, func() time.Time { return now }), func(c *fiber.Ctx) error { return nil })

	for i, want := range []int{200, 200, 429} {
		if got := send(t, app, "GET", "/", "203.0.113.1").StatusCode; got != want {
			t.Errorf("request %d: got %d, want %d", i+1, got, want)
		}
	}
	if got := send(t, app, "GET", "/", "203.0.113.2").StatusCode; got != 200 {
		t.Errorf("another client: got %d, want 200", got)
	}
	now = now.Add(time.Minute)
	if got := send(t, app, "GET", "/", "203.0.113.1").StatusCode; got != 200 {
		t.Errorf("after the window: got %d, want 200", got)
	}
}

func TestFailureLimiterCountsOnlyFailures(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := NewFailureLimiter(2, time.Minute, func() time.Time { return now })
	app := fiber.New()
	app.Get("/:result", func(c *fiber.Ctx) error {
		if f.Blocked(c) {
			return c.SendStatus(429)
		}
		if c.Params("result") == "bad" {
			f.Fail(c)
		}
		return nil
	})
	for i, step := range []struct {
		path string
		want int
	}{{"/ok", 200}, {"/ok", 200}, {"/ok", 200}, {"/bad", 200}, {"/bad", 200}, {"/ok", 429}} {
		if got := send(t, app, "GET", step.path, "203.0.113.1").StatusCode; got != step.want {
			t.Errorf("step %d %s: got %d, want %d", i+1, step.path, got, step.want)
		}
	}
	now = now.Add(time.Minute)
	if got := send(t, app, "GET", "/ok", "203.0.113.1").StatusCode; got != 200 {
		t.Errorf("after the window: got %d, want 200", got)
	}
}

func TestExpiredWindowsAreSweptAtMostOnceAMinute(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := &windowLimiter{max: 1, window: time.Second, hits: map[string]*hitWindow{}}
	fill := func(prefix string) {
		for i := range 10001 {
			l.hits[prefix+strconv.Itoa(i)] = &hitWindow{start: now, count: 1}
		}
	}

	fill("a")
	now = now.Add(time.Second)
	l.allow("x", now)
	if len(l.hits) != 1 {
		t.Fatalf("first sweep left %d entries, want 1", len(l.hits))
	}
	fill("b")
	now = now.Add(59 * time.Second)
	l.allow("x", now)
	if len(l.hits) != 10002 {
		t.Errorf("swept again within a minute: %d entries", len(l.hits))
	}
	now = now.Add(time.Second)
	l.allow("x", now)
	if len(l.hits) != 1 {
		t.Errorf("no sweep after a minute: %d entries", len(l.hits))
	}
}
