type: added

Indexing now detects Litestar HTTP routes: methods of `Controller`, `SecureController` and `PublicController` subclasses prefixed by the class `path`, and module-level `@get`/`@post`/`@route` handlers in files that import Litestar. Framework route detection is driven by declarative packs in `rules/routes.toml`.
