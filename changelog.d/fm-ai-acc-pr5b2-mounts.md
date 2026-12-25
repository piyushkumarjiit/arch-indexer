type: added

Express route analysis now evaluates `.use()` middleware, mount chains, source order, control-flow certainty, and path/regex scopes across `app` and `Router` instances so mounted and router-guarded routes report `protected`, `optional`, or `not_determined`. Existing indexes need one `index --force-full` run to pick up the new results.
