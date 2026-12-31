package httpx

import (
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestSameOrigin(t *testing.T) {
	check, err := SameOrigin("https://App.example.com:443/", func(path string) bool { return path == "/mcp" })
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Use(check)
	app.All("/*", func(c *fiber.Ctx) error { return nil })

	for _, tc := range []struct {
		name, method, path string
		headers            []string
		want               int
	}{
		{"own origin", "POST", "/x", []string{"Origin", "https://app.example.com"}, 200},
		{"own referer", "POST", "/x", []string{"Referer", "https://app.example.com/page"}, 200},
		{"other origin", "POST", "/x", []string{"Origin", "https://evil.test"}, 403},
		{"origin beats referer", "POST", "/x", []string{"Origin", "https://evil.test", "Referer", "https://app.example.com/"}, 403},
		{"other scheme", "DELETE", "/x", []string{"Origin", "http://app.example.com"}, 403},
		{"neither", "POST", "/x", nil, 403},
		{"reads are not checked", "GET", "/x", nil, 200},
		{"exempt path", "POST", "/mcp", nil, 200},
		{"only the exempt path", "POST", "/mcpx", nil, 403},
	} {
		if got := send(t, app, tc.method, tc.path, "", tc.headers...).StatusCode; got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestSameOriginWithNoExemptionsAndBadBase(t *testing.T) {
	check, err := SameOrigin("https://app.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Use(check)
	app.All("/*", func(c *fiber.Ctx) error { return nil })
	if got := send(t, app, "POST", "/mcp", "").StatusCode; got != 403 {
		t.Errorf("got %d, want 403", got)
	}
	for _, base := range []string{"", "app.example.com", "ftp://app.example.com"} {
		if _, err := SameOrigin(base, nil); err == nil {
			t.Errorf("SameOrigin(%q) accepted", base)
		}
	}
}

func TestOriginMatches(t *testing.T) {
	for header, want := range map[string]bool{
		"https://app.example.com": true, "https://evil.test": false, "null": false, "": false,
	} {
		if got := OriginMatches("https://app.example.com", header); got != want {
			t.Errorf("%q: got %v, want %v", header, got, want)
		}
	}
}

func TestFormURL(t *testing.T) {
	for _, bad := range []string{
		"", "/f/x", "http://forms.example.com/f", "https://", "https://a;b/f", "https://a,b/f", "https://a'b/f", `https://a"b/f`,
	} {
		if ValidFormURL(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	const good = "https://Forms.Example.com:443/f/x?a=1"
	if !ValidFormURL(good) {
		t.Errorf("refused %q", good)
	}
	if got := FormOrigin(good); got != "https://Forms.Example.com:443" {
		t.Errorf("FormOrigin: %q", got)
	}
}
