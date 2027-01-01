package httpx_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/drkgrntt/appkit/httpx"
)

func TestNoContentEncoding(t *testing.T) {
	reached := false
	app := fiber.New()
	app.Use(httpx.NoContentEncoding())
	app.All("/", func(c *fiber.Ctx) error {
		reached = true
		return c.SendString("ok")
	})
	send := func(method string, headers [][2]string) (int, string) {
		t.Helper()
		reached = false
		req := httptest.NewRequest(method, "/", strings.NewReader("body"))
		for _, h := range headers {
			req.Header.Add(h[0], h[1])
		}
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	if status, _ := send("POST", nil); status != http.StatusOK || !reached {
		t.Errorf("plain request: %d %v", status, reached)
	}
	for name, headers := range map[string][][2]string{
		"gzip":        {{"Content-Encoding", "gzip"}},
		"brotli":      {{"Content-Encoding", "br"}},
		"deflate":     {{"Content-Encoding", "deflate"}},
		"identity":    {{"Content-Encoding", "identity"}},
		"chain":       {{"Content-Encoding", "gzip, gzip"}},
		"lower case":  {{"content-encoding", "gzip"}},
		"empty first": {{"Content-Encoding", ""}, {"Content-Encoding", "gzip"}},
	} {
		for _, method := range []string{"POST", "GET", "DELETE"} {
			if status, _ := send(method, headers); status != http.StatusUnsupportedMediaType || reached {
				t.Errorf("%s %s: %d, handler reached %v", method, name, status, reached)
			}
		}
	}
}
