type: added

Routes declared with `@app.route(...)` on a plain Starlette app are now indexed as HTTP entrypoints. Such a route is shown as `protected` when app middleware refuses a caller without login, and as `not_determined` otherwise. Existing indexes need one `--force-full` run to pick up the new routes.
