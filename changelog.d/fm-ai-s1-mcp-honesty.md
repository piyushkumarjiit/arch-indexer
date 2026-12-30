type: fixed

The MCP `api_inventory` tool no longer reports `authenticated: false` or `unprotected_mutating: true` for routes whose login status is `not_determined`; those rows omit both fields, and mutating ones carry `review_login: true` instead. Its `summary` now adds `login_not_determined` and `review_login_count` and leaves these routes out of the `unauthenticated` count, while `unauthenticated_only` still lists them. The `query inventory` CLI output is unchanged.
