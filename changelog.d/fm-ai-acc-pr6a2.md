type: added

Added 8 Flask session keys (`username`, `userid`, `logged_in`, `loggedin`, `authenticated`, `is_admin`, `admin`, `admin_logged_in`), `import flask` / `import flask as x` resolution (including `flask.url_for`), a `before_request` / `before_app_request` / `before_request_funcs` session-write check, and incremental re-evaluation when Flask hook files are added, edited, or removed.
