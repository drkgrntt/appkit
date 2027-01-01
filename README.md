# appkit

Shared plumbing for small Go web apps built on Fiber and Postgres.

| Package | What it does |
|---|---|
| `apperr` | Marks which errors are the user's; a Fiber error handler that never leaks the rest |
| `orgctx` | Carries the org, user and org menu through a request context |
| `db` | Connection settings, pool setup and goose migrations (your app embeds its own) |
| `httpx` | Per-client rate limits and login budget, security headers and CSP, same-origin check, refusal of compressed request bodies (`NoContentEncoding`: mount it first, or a small body can expand without limit), access-form URL check |
| `password` | bcrypt passwords: sign in, change and reset, with an app hook in the same transaction |
| `account` | Forgot password, change email and sign out everywhere: routes, emailed single-use links and the pages |
| `invite` | An org owner invites someone by email: routes, single-use links, the Settings section and the accept pages |
| `mail` | Plain-text email through Mailgun (`MG_DOMAIN`, `MG_KEY`, `MG_FROM`, optional `MG_API_BASE`) |
| `apikey` | API tokens: how one is made, hashed and named. `apikey/orgkeys` (one org per token) and `apikey/userkeys` (one user, with expiry) keep the records |
| `mcpauth` | Bearer-token check in front of an MCP handler, with an Origin check, a bad-token limit and, with orgs, an address per org |
| `oauth` | Sign-in for MCP connectors (Claude, ChatGPT): an OAuth 2.1 server with client registration, consent, rotating tokens and the Settings section |
| `session` | Browser sessions: tokens, lifetimes, the cookie, rotating and signing out. `session/orgsessions` (one org at a time, with switching) and `session/usersessions` (one user) keep the records |
| `usage` | Counts of signed-in pages (by route pattern) and MCP tool calls per org, user and day: buffered writes, a year's retention, the owner's report |
| `totp` | Authenticator-app codes (RFC 6238, SHA-1, 6 digits, 30 seconds) |
| `twofactor` | An optional second sign-in step: encrypted secrets, single-use codes and recovery codes, hourly and daily caps on wrong authenticator codes and the pending sign-in between password and code |
| `theme` | The light or dark choice: its cookie, the middleware that reads it and the handler that saves it |
| `ui` | The base rules of the apps' stylesheet, the theme picker and the Settings nav link |
| `sqllint` | Test check: SQL on owned tables must filter or insert `org_id` (or another column) |

Notes:

- `httpx.ClientKey` trusts `CF-Connecting-IP` and `X-Real-IP`: your app must only be reachable through the proxy that sets them.
- `db` connects with `sslmode=disable`: it expects Postgres on the same host.
- `password` leaves ending sessions, revoking tokens and refusing a demo account to your app. It expects a `users` table with `id`, `email`, `password_hash` and `updated_at`.
- `orgkeys` and `userkeys` leave who may make or revoke a token, and refusing a demo account, to your app. Their package comments list the columns they expect.
- `session` stores only a hash of each token. `orgsessions` and `usersessions` expect a `sessions` table whose columns their package comments list. Which paths are public, and what happens to sessions when a member is removed, are your app's.
- `account` expects five more columns on `users` and a trigger that clears them when the password or email changes; its package comment lists them. Add the paths `account.Public` names to your app's public ones, and keep your same-origin check in front of every route.
- `invite` expects an `invites` table and `orgs.member_limit`; its package comment lists them. Add the path `invite.Public` names to your app's public ones, and mount `account` too, which serves the page's script.
- `oauth` expects `oauth_clients`, `oauth_grants` and `oauth_tokens`; its package comment lists the columns. To wire it:
  - The migration adds the foreign keys and triggers that end grants: on member removal, demotion and password change.
  - `oauth.Mount`, then add `oauth.Public` to your public paths, and `oauth.CookieFree` and `mcpauth.IsPath` to the same-origin check's exempt ones. `mcpauth.IsPath` is public too.
  - At `/mcp`, send a token `Store.Owns` to `Store.Authenticate`, and set `mcpauth.Config.ResourceMetadata` to `oauth.MetadataURL(baseURL)`.
  - With orgs, serve it with `mcpauth.Mount`, which adds an address per org (`/mcp/o/<org id>`), so one client can hold a connector for each. There the credential's org, read with `orgctx` from the `Scope`, must be the address's. Consent for that address is fixed to its org.
  - After log in, redirect to `oauth.AfterLogin(c, "/")`. Call `Store.RevokeUser` on sign out everywhere. Show `Server.Section` in Settings.
  - Only Claude's, ChatGPT's and loopback redirect addresses can register (`oauth/redirect.go`).
- `twofactor` is opt-in and expects `two_factor`, `two_factor_recovery_codes` and `two_factor_pending`, plus a trigger that empties the last on a password change; its package comment lists the columns. The app supplies a `Sealer` to encrypt secrets, the pages and the pending cookie. To wire it:
  - After a correct password, if `Enabled`, make no session: `Start`, and keep the token in its own short cookie. On the code page, rate limit by address, then `Attempt`, `Check`, `Finish`, and only then the session. Check `Enabled` again after making a session without a code, and drop the session if it is on now.
  - `Begin`, `Setup` and `Enable` take the session's id, so only the session that started a setup can finish it. The caps don't cover recovery codes, and nothing but a new window or `Disable` clears them; a password reset doesn't.
  - Whatever hands out lasting access should recheck in its own transaction: lock the user's row, then `orgsessions.Held` and whether it is on.
  - `Enable` takes a hook that must end the user's other sessions (`orgsessions.EndOthers`). A password change that signs the browser in again needs `orgsessions.EndAllHeld`, so a session ended by `Enable` can't come back.
  - Set `oauth.Config.SecondFactor` to the store, and call `Check` wherever else a fresh code is wanted, such as making an API token.
  - `Disable` asks for nothing: check the password and a code first, and give the operator a command for someone who lost both phone and codes.
- `usage` expects a `usage_counts` table; its package comment lists the columns. Mount `Recorder.Middleware` after the session check, put `Recorder.Context` on an MCP request, call `usage.CountTool` from the tool wrapper, serve `usage.Read` as a tool and call `Recorder.Close` on shutdown. Its age-based prune is the one statement that spans orgs.
- `sqllint` only reads the directories you give it.
- `ui.WithBase` puts `ui/base.css` in front of your stylesheet, so the page still loads one file at one address. Your stylesheet sets `--accent`, `--accent-soft` and `--accent-text` (light, dark and `data-theme="dark"`) and your own menu breakpoint. Hash the file it serves, not the one on disk, if you version its address.
- `ui` is written in [templ](https://templ.guide). Use the templ version in `go.mod`; `make generate` rewrites the committed `*_templ.go` files.

`make all` builds, vets and tests. The tests need Docker. CI runs it, then `govulncheck ./...`.

`scripts/deploy.sh <app>...` deploys the apps by hand, once `main` is pushed and CI has passed.
