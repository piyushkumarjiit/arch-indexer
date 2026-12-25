type: added

Flask and Django routes guarded by custom login decorators, Django URLconf wrappers, views that only hand the request to guarded views, or `flask_httpauth` `login_required` are now reported as `protected` when the guard refuses anonymous callers. Existing indexes need one `index --force-full` run to pick up the new results.
