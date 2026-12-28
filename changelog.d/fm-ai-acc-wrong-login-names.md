type: fixed

Go and NestJS routes are no longer reported as login-protected just because a middleware, guard or decorator has a login-sounding name. A route now shows as protected only when the code proves a login check, such as a known library middleware or a guard that refuses callers without a login header, and otherwise shows as not determined. Inventory, OpenAPI export, audit and query output now follow this login status.
