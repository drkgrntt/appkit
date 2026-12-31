# appkit

Shared plumbing for small Go web apps built on Fiber and Postgres.

| Package | What it does |
|---|---|
| `apperr` | Marks which errors are the user's; a Fiber error handler that never leaks the rest |
| `orgctx` | Carries the org, user and org menu through a request context |
| `db` | Connection settings, pool setup and goose migrations (your app embeds its own) |
| `httpx` | Per-client rate limits and login budget, security headers and CSP, same-origin check, access-form URL check |
| `sqllint` | Test check: SQL on org-owned tables must filter or insert `org_id` |

Notes:

- `httpx.ClientKey` trusts `CF-Connecting-IP` and `X-Real-IP`: your app must only be reachable through the proxy that sets them.
- `db` connects with `sslmode=disable`: it expects Postgres on the same host.
- `sqllint` only reads the directories you give it.

`make all` builds, vets and tests. The tests need Docker.
