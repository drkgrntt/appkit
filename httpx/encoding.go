package httpx

import "github.com/gofiber/fiber/v2"

// NoContentEncoding refuses any request that says its body is encoded. Mount it
// before anything that can read a body.
//
// Fiber's Body and BodyParser, and fasthttp's multipart reader behind FormValue
// and FormFile, decompress such a body with no size limit, so BodyLimit does not
// bound them: a few kilobytes can take all of a server's memory. Browsers and
// MCP clients send requests uncompressed.
func NoContentEncoding() fiber.Handler {
	return func(c *fiber.Ctx) error {
		if len(c.Request().Header.PeekAll(fiber.HeaderContentEncoding)) > 0 {
			return fiber.NewError(fiber.StatusUnsupportedMediaType, "Send the request body without compression.")
		}
		return c.Next()
	}
}
