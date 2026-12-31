type: changed

Go routes are now marked `protected` when a project login middleware for `gin`, `echo`, `net/http`, Fiber or PocketBase provably refuses strangers, for example with `c.AbortWithStatus(401)`, and is applied through router or group `Use`, Fiber `Group(prefix, mw)`, or a PocketBase `OnServe` hook. Fiber `basicauth`, `keyauth` and `jwt` middleware also count unless their config can skip or override the check.
