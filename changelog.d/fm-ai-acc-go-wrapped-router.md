type: fixed

Go routes registered on unknown or wrapped router values now report `partial` confidence instead of `exact`, non-router calls like `ctx.Any("user", u)` with non-address first arguments are ignored, and registered paths without a leading slash are normalized with a single leading slash.
