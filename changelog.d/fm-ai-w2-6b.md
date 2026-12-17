type: added

Indexing now supports the `fluent_builder` declarative route-pack primitive in `core/route_rules.py` and ships built-in packs for Loco (`builtin:routes.loco`, excluding `tests_cfg/`) and Hono (`builtin:routes.hono`, including `.basePath()`, `.on()`, and `.route()` sub-router mounts) in `rules/routes.toml`.
