package apperr

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// A path can carry a one-time secret, so only the route pattern is logged.
func TestHandlerLogsTheRouteNotThePath(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	app := fiber.New(fiber.Config{ErrorHandler: Handler})
	app.Put("/upload/:secret", func(*fiber.Ctx) error { return errors.New("boom") })
	if _, err := app.Test(httptest.NewRequest("PUT", "/upload/s3cr3t-value", nil)); err != nil {
		t.Fatal(err)
	}
	if got := log.String(); strings.Contains(got, "s3cr3t-value") || !strings.Contains(got, "/upload/:secret") {
		t.Errorf("log = %q", got)
	}
}
