type: added

Indexing now detects Koa HTTP routes from `@koa/router` and `koa-router` routers (`builtin:routes.koa`), including the constructor `prefix` option, `.prefix()`, and sub-router mounts via `.use(path, sub.routes())`.
