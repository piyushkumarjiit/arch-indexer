type: added

Added Next.js `middleware.ts` / `src/middleware.ts` login analysis gated on literal `config.matcher` strings/arrays (excluding negative-lookahead regexes and computed expressions) and verified auth primitives (`clerkMiddleware` with `auth.protect()`, `next-auth` `auth()` wrapper, `jwtVerify`, and `supabase.auth.getUser()`), while excluding unverified `cookies.get(...)` and header presence checks.
