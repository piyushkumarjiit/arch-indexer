type: added

Flask and Django routes guarded by custom login decorators, Django URLconf wrappers, views that only hand the request to guarded views, or `flask_httpauth` `login_required` are now reported as `protected` when the guard refuses anonymous callers. Existing indexes need one `index --force-full` run to pick up the new results. Known limit: a decorator or Django URLconf wrapper placed outside a login guard that bypasses it (for example via `f.__wrapped__`, signing the caller in, or short-circuiting with a cached response) is not detected, so the route still reads `protected`.
