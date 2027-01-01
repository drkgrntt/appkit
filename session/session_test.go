package session_test

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/drkgrntt/appkit/session"
	"github.com/drkgrntt/appkit/sqllint"
)

// A token and stored hash in the form the apps' own code made before it moved
// here. Rows like this must keep signing people in.
const (
	oldToken = "b2xkLWNvZGUtc2Vzc2lvbi1jdXJyZW50LXRva2VuISE"
	oldHash  = "d5c09e7b8f9b086dd1c5429ea5e06a0ef64bbaab5803cdb431a3967ce2e01281"
)

func TestTokens(t *testing.T) {
	if got := session.Hash(oldToken); got != oldHash {
		t.Errorf("hash of an old token is %s", got)
	}
	a, hash, err := session.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := session.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	// 32 random bytes in unpadded URL base64.
	if len(a) != 43 || strings.ContainsAny(a, "+/=") || a == b || hash != session.Hash(a) {
		t.Errorf("tokens %q, %q", a, b)
	}
}

func TestLifetimes(t *testing.T) {
	if session.Lifetime != 720*time.Hour || session.RotateAfter != 24*time.Hour || session.Overlap != 5*time.Minute {
		t.Error("a lifetime changed")
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v := session.Session{TokenHash: oldHash, RotatedAt: at}
	if v.NeedsRotation(oldToken, at.Add(session.RotateAfter-time.Second)) {
		t.Error("rotated too early")
	}
	if !v.NeedsRotation(oldToken, at.Add(session.RotateAfter)) {
		t.Error("should rotate")
	}
	if v.NeedsRotation("the previous token", at.Add(48*time.Hour)) {
		t.Error("only the current token rotates")
	}
}

func respond(t *testing.T, method string, htmx bool, h fiber.Handler) (int, map[string][]string, string) {
	t.Helper()
	app := fiber.New()
	app.All("/x", h)
	req := httptest.NewRequest(method, "/x", nil)
	if htmx {
		req.Header.Set("HX-Request", "true")
	}
	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header, string(body)
}

func TestCookie(t *testing.T) {
	set := func(secure bool) string {
		_, header, _ := respond(t, "GET", false, func(c *fiber.Ctx) error {
			session.SetCookie(c, "app_session", "tok", secure)
			return nil
		})
		return strings.Join(header["Set-Cookie"], "\n")
	}
	for _, secure := range []bool{true, false} {
		got := set(secure)
		want := []string{"app_session=tok", "max-age=2592000", "path=/", "HttpOnly", "SameSite=Lax"}
		for _, part := range want {
			if !strings.Contains(got, part) {
				t.Errorf("cookie %q lacks %q", got, part)
			}
		}
		if strings.Contains(got, "; secure") != secure || strings.Contains(got, "domain=") {
			t.Errorf("secure %v: %q", secure, got)
		}
	}
	_, header, _ := respond(t, "GET", false, func(c *fiber.Ctx) error {
		session.ClearCookie(c, "app_session", true)
		return nil
	})
	got := strings.Join(header["Set-Cookie"], "\n")
	// fasthttp sends a negative max-age as max-age=0, which expires the cookie.
	for _, part := range []string{"app_session=;", "max-age=0", "path=/", "HttpOnly", "secure", "SameSite=Lax"} {
		if !strings.Contains(got, part) {
			t.Errorf("cleared cookie %q lacks %q", got, part)
		}
	}
}

func TestSignedOut(t *testing.T) {
	for _, c := range []struct {
		method           string
		htmx             bool
		status           int
		location, htmxTo string
	}{
		{"GET", false, 303, "/login", ""},
		{"HEAD", false, 303, "/login", ""},
		{"GET", true, 401, "", "/login"},
		{"POST", false, 401, "", ""},
		{"POST", true, 401, "", "/login"},
	} {
		status, header, body := respond(t, c.method, c.htmx, session.SignedOut)
		get := func(k string) string { return strings.Join(header[k], ",") }
		if status != c.status || get("Location") != c.location || get("Hx-Redirect") != c.htmxTo {
			t.Errorf("%s htmx=%v: %d %v", c.method, c.htmx, status, header)
		}
		if status == 401 && c.method != "HEAD" && body != "Your session has ended. Log in again." {
			t.Errorf("body %q", body)
		}
	}
}

// Only this package's own files: the stores below have their own scans.
func TestEverySQLStatementFiltersByOrg(t *testing.T) {
	sqllint.Rules{Tables: []string{"sessions"}}.Scan(t, 2, "session.go", "cookie.go")
}
