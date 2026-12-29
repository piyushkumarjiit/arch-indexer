type: fixed

FastAPI routes are now shown as protected only when a `Depends` or `Security` dependency really refuses a caller who sends no login. A route is no longer counted as protected just because it uses `Security(...)`, a login scheme set to `auto_error=False`, or a helper whose body checks nothing.
