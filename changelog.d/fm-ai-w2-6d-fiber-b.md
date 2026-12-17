type: added

Indexing now detects Go Fiber HTTP routes through the built-in `builtin:routes.fiber` pack, including `app.Group()` prefixes, `app.Mount()` sub-apps and `app.Add()` multi-method routes. A `go.mod` that declares `github.com/gofiber/fiber` now enables declarative route packs.
