type: fixed

Re-check non-`verified_only` TypeScript/Express guards with forged login headers so `TOKEN_CHECKS` (`jwt.verify`, `jose.jwtVerify`, `hono/jwt`) failures swallowed by `catch { next() }`, `next("route")`, fallthrough, unchecked `jwt.decode`, or unreadable `finally`/`switch` resolve to `not_determined`/`unresolved_guard` instead of `protected`.
