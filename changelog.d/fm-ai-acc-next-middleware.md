type: added

Next.js route handlers are now marked as requiring login when the project's `middleware.ts` covers them with a literal `config.matcher` and really verifies the login, for example with Clerk `auth.protect()`, a `next-auth` `auth()` wrapper, `jose` `jwtVerify`, or Supabase `auth.getUser()`. Middleware that only checks that a cookie or header is present, or whose matcher is computed or uses a negative lookahead, does not count.
