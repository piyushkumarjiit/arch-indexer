type: fixed

Spring controllers with a relative class-level `@RequestMapping` prefix now produce routes with a leading `/`, and OpenAPI operations linked to Spring controllers now include the service's `server.servlet.context-path`. Go route paths built with `fmt.Sprintf` or `net/http` `Method*` constants (including `CONNECT` and `TRACE` method patterns) are now extracted, and handlers wrapped in nested middleware calls link to the in-repo handler.
