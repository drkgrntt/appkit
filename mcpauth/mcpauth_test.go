package mcpauth_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/mcpauth"
)

type key struct{}

func app(t *testing.T, now func() time.Time, served *int) *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: apperr.Handler})
	h := mcpauth.New(mcpauth.Config{
		BaseURL: "https://app.example.com",
		Now:     now,
		Authenticate: func(_ context.Context, secret string, _ time.Time) (mcpauth.Scope, error) {
			switch secret {
			case "good":
				return func(ctx context.Context) context.Context { return context.WithValue(ctx, key{}, "org-1") }, nil
			case "broken":
				return nil, errors.New("database is down")
			case "scopeless":
				return nil, nil
			}
			return nil, apikey.ErrNoToken
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*served++
			if _, ok := r.Context().Deadline(); !ok {
				t.Error("no deadline")
			}
			v, _ := r.Context().Value(key{}).(string)
			io.WriteString(w, v)
		}),
	})
	app.Post("/mcp", h)
	app.Get("/mcp", h)
	return app
}

func do(t *testing.T, app *fiber.App, method string, headers ...string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest(method, "/mcp", nil)
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header.Get("WWW-Authenticate")
}

func TestChecks(t *testing.T) {
	var served int
	a := app(t, time.Now, &served)
	const denied = "A valid API token is required."
	for _, c := range []struct {
		name    string
		headers []string
		status  int
		body    string
		auth    string
	}{
		{"no header", nil, 401, denied, "Bearer"},
		{"another scheme", []string{"Authorization", "Basic good"}, 401, denied, "Bearer"},
		{"empty token", []string{"Authorization", "Bearer   "}, 401, denied, "Bearer"},
		{"bad token", []string{"Authorization", "Bearer nope"}, 401, denied, "Bearer"},
		{"good", []string{"Authorization", "bearer  good "}, 200, "org-1", ""},
		{"own origin", []string{"Authorization", "Bearer good", "Origin", "https://app.example.com"}, 200, "org-1", ""},
		{"other origin", []string{"Authorization", "Bearer good", "Origin", "https://evil.example.com"}, 403, "Cross-origin request refused.", ""},
		{"lookup failed", []string{"Authorization", "Bearer broken"}, 500, "Something went wrong.", ""},
		{"no scope", []string{"Authorization", "Bearer scopeless"}, 500, "Something went wrong.", ""},
	} {
		status, body, auth := do(t, a, "POST", c.headers...)
		if status != c.status || body != c.body || auth != c.auth {
			t.Errorf("%s: %d %q %q", c.name, status, body, auth)
		}
	}
	if served != 2 {
		t.Errorf("the handler ran %d times, want 2", served)
	}
}

func TestBadTokensAreLimited(t *testing.T) {
	now := time.Now()
	var served int
	a := app(t, func() time.Time { return now }, &served)
	// Requests with no token are not guesses and don't count.
	for range mcpauth.MaxFailures * 2 {
		do(t, a, "POST")
	}
	for i := range mcpauth.MaxFailures {
		method := []string{"POST", "GET"}[i%2] // one count for every verb
		if status, _, _ := do(t, a, method, "Authorization", "Bearer nope"); status != 401 {
			t.Fatalf("try %d: %d", i+1, status)
		}
	}
	status, body, _ := do(t, a, "POST", "Authorization", "Bearer good")
	if status != 429 || body != "Too many bad tokens. Wait a few minutes." {
		t.Errorf("after the limit: %d %q", status, body)
	}
	if status, _, _ := do(t, a, "POST", "Authorization", "Bearer good", "CF-Connecting-IP", "192.0.2.9"); status != 200 {
		t.Errorf("another client: %d", status)
	}
	now = now.Add(mcpauth.Window)
	if status, _, _ := do(t, a, "POST", "Authorization", "Bearer good"); status != 200 {
		t.Errorf("after the window: %d", status)
	}
}
