# Benchmark Labelling Guide

This one-page rubric governs how ground-truth blind keys are labelled for fresh benchmark projects.

## 1. Protocol (Before Running the Tool)

1. **Source-only, two independent passes:** Two labellers (or two independent passes) must label each repository from source code **before** anyone runs `arch-indexer` on it.
2. **Record the key hash first:** Compute and commit the key's `sha256` hash before the first tool run on that repository. Never adjust labels after inspecting tool output unless adjudicating a documented ambiguity in a separate changelog entry.
3. **Disagreement stop rule:** Compare the two passes on login (`auth`) and outside-service (`external_sinks`) rows. If they disagree on **more than 10%** of rows in either category, stop, resolve the ambiguity in this rubric, and re-label before scoring.
4. **Exhaustive outside calls:** Set `"exhaustive": {"external_sinks": true}` on fresh-project keys so the scorer reports false-positive counts and FP rates alongside recall.

## 2. Route Login Labels (`required`, `none`, `optional`)

Label every in-scope HTTP route by what the server code enforces at runtime:

- **`required`**: The route rejects unauthenticated requests (401/403/redirect to login) via a **verified** identity check (e.g., JWT signature verification, session store lookup, framework/library auth middleware, or `auth()`/`getUser()` guard). An unverified cookie/header presence check (e.g. `if (!req.cookies.get('session'))` with no verification) is **not** `required`.
- **`none`** (public): The route is intentionally open to unauthenticated callers (no auth check, or explicitly opted out with `@Public()` / `[AllowAnonymous]` / `Security(scopes=[])`).
- **`optional`**: The route reads session/auth state when present (e.g. `session?.user?.name ?? null` or `jwtauth.Verifier` without `Authenticator`) and still serves a normal response when unauthenticated.

## 3. Store vs. Outside Service (`data_stores` vs. `external_sinks`)

- **Store (`data_stores`)**: Any persistence, cache, search index, or message broker owned by the application's own deployment/data tier (e.g. PostgreSQL, MySQL, SQLite, MongoDB, Redis, Elasticsearch, Kafka, RabbitMQ, S3/object storage used as app storage).
- **Outside service (`external_sinks`)**: Outbound calls to third-party or external HTTP/RPC/API services (e.g. Stripe, GitHub API, Twilio, OpenAI, arbitrary `https://...` endpoints, webhooks) that are **not** local OS primitives (`env`, `filesystem`, `stdout`, `subprocess`, `libc:*`).
- **Scope rule:** Exclude test files, `examples/` / `example/` paths, and dead/unreachable code.
