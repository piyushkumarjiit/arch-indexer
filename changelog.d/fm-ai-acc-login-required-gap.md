type: fixed

A Python route is no longer shown as `protected` only because its decorator is called `login_required`. The name counts when it comes from Django, Flask-Login, Flask-Security or Quart-Auth; one written in the project is read, and the route is `not_determined` unless that code refuses a caller who is not signed in. Litestar still accepts the name alone, and on Flask, Django and FastAPI a name that nothing in the file defines or imports still counts. Existing indexes need one `--force-full` run to pick up the new results.
