type: added

Recognise same-repo login-error classes (literal 401/403 status or `UNAUTHORIZED`/`UNAUTHENTICATED`/`FORBIDDEN` mapped by a 4-parameter Express error handler), accept absent-cookie/header refusals when paired with a `TOKEN_CHECKS` verification on the same token with no anonymous `next()` path, treat `catch { next(); }` as `not_determined`, and record `auth_status_reason` on all TypeScript/JavaScript and OpenAPI `not_determined` HTTP routes.
