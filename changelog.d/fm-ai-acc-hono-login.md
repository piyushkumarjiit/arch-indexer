type: added

Hono routes (`builtin:routes.hono`) now report `protected` or `not_determined` login status by replaying `.use` middleware, mounts, `basePath`, and route guards for an unauthenticated visitor.
