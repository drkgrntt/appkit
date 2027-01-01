# appkit

Shared plumbing for small Go web apps built on Fiber and Postgres.

| Package | What it does |
|---|---|
| `apperr` | Marks which errors are the user's; a Fiber error handler that never leaks the rest |
| `orgctx` | Carries the org, user and org menu through a request context |
| `db` | Connection settings, pool setup and goose migrations (your app embeds its own) |
| `httpx` | Per-client rate limits and login budget, security headers and CSP, same-origin check, access-form URL check |
| `password` | bcrypt passwords: sign in, change and reset, with an app hook in the same transaction |
| `apikey` | API tokens: how one is made, hashed and named. `apikey/orgkeys` (one org per token) and `apikey/userkeys` (one user, with expiry) keep the records |
| `mcpauth` | Bearer-token check in front of an MCP handler, with an Origin check and a bad-token limit |
| `session` | Browser sessions: tokens, lifetimes, the cookie, rotating and signing out. `session/orgsessions` (one org at a time, with switching) and `session/usersessions` (one user) keep the records |
| `sqllint` | Test check: SQL on owned tables must filter or insert `org_id` (or another column) |

Notes:

- `httpx.ClientKey` trusts `CF-Connecting-IP` and `X-Real-IP`: your app must only be reachable through the proxy that sets them.
- `db` connects with `sslmode=disable`: it expects Postgres on the same host.
- `password` leaves ending sessions, revoking tokens and refusing a demo account to your app. It expects a `users` table with `id`, `email`, `password_hash` and `updated_at`.
- `orgkeys` and `userkeys` leave who may make or revoke a token, and refusing a demo account, to your app. Their package comments list the columns they expect.
- `session` stores only a hash of each token. `orgsessions` and `usersessions` expect a `sessions` table whose columns their package comments list. Which paths are public, and what happens to sessions when a member is removed, are your app's.
- `sqllint` only reads the directories you give it.

`make all` builds, vets and tests. The tests need Docker.
