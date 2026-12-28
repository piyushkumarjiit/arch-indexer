type: fixed

A Flask route is no longer shown as `protected` when code that Flask runs for every request (a `before_request` or `after_request` hook, a session interface, or a subclass of `Flask`, `Request` or `Response`) may sign every visitor in before the login check runs. Hooks that only read the session, set other values, or sign in the owner of a token keep the route `protected`; a hook that cannot be read makes it `not_determined`. Existing indexes need one `--force-full` run to pick up the new results.
