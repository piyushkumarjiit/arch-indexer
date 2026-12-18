type: added

Entrypoint indexing now records auth guards, decorators, and middleware in `auth_symbols_json` for Litestar, Hono, Koa, Fiber, Loco, and Poem routes, so `ai_audit` can tell protected mutating routes from unprotected ones. Added HTTP route detection for Sanic, Quart, aiohttp, Elysia, and Restify, including blueprint and router mounts and Elysia `.group` prefixes. Path-scoped middleware, auth opt-out options such as Litestar `exclude_from_auth`, and Elysia hook objects do not count as route protection.
