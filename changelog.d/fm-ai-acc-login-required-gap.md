type: fixed

A Python route is no longer shown as `protected` only because its decorator is called `login_required`. The name counts when it comes from Django, Flask-Login, Flask-Security or Quart-Auth; one written in the project is read, and the route is `not_determined` unless that code refuses a caller who is not signed in. On Litestar the name never counts. Existing indexes need one `--force-full` run to pick up the new results.
