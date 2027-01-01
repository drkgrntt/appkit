package theme

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

func TestParseAcceptsOnlyTheTwoChoices(t *testing.T) {
	for in, want := range map[string]string{"light": "light", "dark": "dark", "": "", "Dark": "", "blue": "", `dark"><script>`: ""} {
		if got := Parse(in); got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
		if got := From(With(context.Background(), in)); got != want {
			t.Errorf("From(With(%q)) = %q, want %q", in, got, want)
		}
	}
	if got := From(context.Background()); got != "" {
		t.Errorf("From with nothing set = %q", got)
	}
}

func TestMiddlewarePassesTheCookieToTheViews(t *testing.T) {
	app := fiber.New()
	app.Use(Middleware())
	app.Get("/", func(c *fiber.Ctx) error { return c.SendString("[" + From(c.UserContext()) + "]") })

	for cookie, want := range map[string]string{"": "[]", "theme=dark": "[dark]", "theme=light": "[light]", "theme=neon": "[]"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", cookie)
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		if string(body) != want {
			t.Errorf("cookie %q: body = %q, want %q", cookie, body, want)
		}
	}
}

func TestHandlerSavesAndForgetsTheChoice(t *testing.T) {
	now := time.Date(2030, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, secure := range []bool{true, false} {
		app := fiber.New()
		app.Post(Path, Handler(secure, func() time.Time { return now }))
		for sent, want := range map[string]string{"dark": "dark", "light": "light", "": "", "neon": ""} {
			req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(url.Values{"theme": {sent}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != fiber.StatusSeeOther || res.Header.Get("Location") != "/settings" {
				t.Errorf("post %q: %d to %q", sent, res.StatusCode, res.Header.Get("Location"))
			}
			cookies := res.Cookies()
			if len(cookies) != 1 {
				t.Fatalf("post %q: %d cookies", sent, len(cookies))
			}
			c := cookies[0]
			if c.Name != Cookie || c.Value != want || c.Path != "/" || !c.HttpOnly || c.Secure != secure || c.SameSite != http.SameSiteLaxMode {
				t.Errorf("post %q (secure %v): cookie = %+v", sent, secure, c)
			}
			expires := now.AddDate(1, 0, 0)
			if want == "" {
				expires = time.Unix(0, 0)
			}
			if !c.Expires.Equal(expires) {
				t.Errorf("post %q: expires %v, want %v", sent, c.Expires, expires)
			}
		}
	}
}
