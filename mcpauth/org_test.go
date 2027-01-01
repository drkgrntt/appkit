package mcpauth_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apperr"
	"github.com/drkgrntt/appkit/mcpauth"
	"github.com/drkgrntt/appkit/orgctx"
)

const metadata = "https://app.example.com/.well-known/oauth-protected-resource/mcp"

// orgApp serves every address with the org's id as the body. Token "a" is for
// a, "none" has no org.
func orgApp(config fiber.Config, a uuid.UUID, served *int) *fiber.App {
	config.ErrorHandler = apperr.Handler
	app := fiber.New(config)
	mcpauth.Mount(app, mcpauth.New(mcpauth.Config{
		BaseURL: "https://app.example.com", Now: time.Now, ResourceMetadata: metadata,
		Authenticate: func(_ context.Context, secret string, _ time.Time) (mcpauth.Scope, error) {
			switch secret {
			case "a":
				return func(ctx context.Context) context.Context { return orgctx.With(ctx, a) }, nil
			case "none":
				return func(ctx context.Context) context.Context { return ctx }, nil
			}
			return nil, apikey.ErrNoToken
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*served++
			org, _ := orgctx.From(r.Context())
			io.WriteString(w, org.String())
		}),
	}))
	return app
}

func call(t *testing.T, app *fiber.App, method, path, token string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header.Get("WWW-Authenticate")
}

func TestAnOrgAddressTakesOnlyItsOrgsCredential(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	var served int
	app := orgApp(fiber.Config{StrictRouting: true, CaseSensitive: true}, a, &served)
	for _, method := range []string{"GET", "POST", "DELETE"} {
		if status, body, _ := call(t, app, method, mcpauth.OrgPath(a), "a"); status != 200 || body != a.String() {
			t.Errorf("%s own org: %d %q", method, status, body)
		}
		if status, body, _ := call(t, app, method, "/mcp", "a"); status != 200 || body != a.String() {
			t.Errorf("%s /mcp: %d %q", method, status, body)
		}
		want := `Bearer resource_metadata="` + metadata + "/o/" + b.String() + `", error="invalid_token"`
		if status, _, auth := call(t, app, method, mcpauth.OrgPath(b), "a"); status != 401 || auth != want {
			t.Errorf("%s another org: %d %q", method, status, auth)
		}
	}
	if served != 6 {
		t.Errorf("the handler ran %d times, want 6", served)
	}
	// A credential with no org narrows to nothing, not to everything.
	if status, _, _ := call(t, app, "POST", mcpauth.OrgPath(a), "none"); status != 401 {
		t.Errorf("no org: %d", status)
	}
	// With no token the answer names the address's own metadata.
	want := `Bearer resource_metadata="` + metadata + "/o/" + b.String() + `"`
	if status, _, auth := call(t, app, "POST", mcpauth.OrgPath(b), ""); status != 401 || auth != want {
		t.Errorf("no token: %d %q", status, auth)
	}
	if _, _, auth := call(t, app, "POST", "/mcp", ""); auth != `Bearer resource_metadata="`+metadata+`"` {
		t.Errorf("/mcp challenge: %q", auth)
	}
}

// Only one spelling of an org is an address, however the app routes.
func TestOnlyTheCanonicalOrgAddressIsServed(t *testing.T) {
	a := uuid.New()
	var served int
	for _, config := range []fiber.Config{{StrictRouting: true, CaseSensitive: true}, {}} {
		app := orgApp(config, a, &served)
		for _, path := range []string{
			"/mcp/o/x", "/mcp/o/" + uuid.Nil.String(), "/mcp/o/" + strings.ToUpper(a.String()),
			"/mcp/o/" + strings.ReplaceAll(a.String(), "-", ""), "/mcp/o/urn:uuid:" + a.String(),
			"/mcp/o/{" + a.String() + "}", mcpauth.OrgPath(a) + "/", "/MCP/o/" + a.String(), "/mcp/O/" + a.String(),
		} {
			if status, _, _ := call(t, app, "POST", path, "a"); status != 404 {
				t.Errorf("%s: %d", path, status)
			}
			if mcpauth.IsPath(path) {
				t.Errorf("%s is taken for an MCP path", path)
			}
		}
	}
	if served != 0 {
		t.Errorf("the handler ran %d times", served)
	}
	if !mcpauth.IsPath("/mcp") || !mcpauth.IsPath(mcpauth.OrgPath(a)) {
		t.Error("the real addresses are not MCP paths")
	}
}

// Both addresses share one count of bad tokens.
func TestOrgAddressSharesTheBadTokenLimit(t *testing.T) {
	a := uuid.New()
	var served int
	app := orgApp(fiber.Config{}, a, &served)
	for i := range mcpauth.MaxFailures {
		path := []string{"/mcp", mcpauth.OrgPath(a)}[i%2]
		if status, _, _ := call(t, app, "POST", path, "nope"); status != 401 {
			t.Fatalf("try %d: %d", i+1, status)
		}
	}
	for _, path := range []string{"/mcp", mcpauth.OrgPath(a), mcpauth.OrgPath(uuid.New())} {
		if status, _, _ := call(t, app, "POST", path, "nope"); status != 429 {
			t.Errorf("%s after the limit: %d", path, status)
		}
	}
	if status, _, _ := call(t, app, "POST", mcpauth.OrgPath(a), "a"); status != 200 {
		t.Errorf("a good token after the limit: %d", status)
	}
}
