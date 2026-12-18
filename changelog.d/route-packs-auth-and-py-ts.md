# Declarative Auth Extraction & Python/TS HTTP Route Packs

- Added declarative auth guard/middleware extraction (`auth_decorators`, `auth_kwargs`, `auth_middleware_patterns`) to `RoutePack` in `src/arch_indexer/core/route_rules.py`, populating `auth_symbols_json` for `litestar`, `hono`, `koa`, `fiber`, `loco`, `poem`, and the new packs.
- Added 5 HTTP route packs to `src/arch_indexer/rules/routes.toml`: `builtin:routes.sanic`, `builtin:routes.quart`, `builtin:routes.aiohttp`, `builtin:routes.elysia`, and `builtin:routes.restify`, along with Python `fluent_builder` decorator/router support and Elysia `.group` callback prefixing.
