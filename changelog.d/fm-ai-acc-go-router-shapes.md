type: fixed

Go routes registered through fluent Gin chains, middleware variables assigned once unconditionally, and project structs embedding `*gin.Engine` (without overriding router methods or fields) now resolve their login middleware and mark routes protected only when the guard runs before the route.
