type: fixed

Fluent-builder routes in TypeScript and JavaScript (such as Hono, Koa and Elysia) whose handler is an inline callback, including one wrapped in a call or a type assertion, now link to a synthetic `<module>#L<line>` symbol covering just that callback, so chained routes get distinct source spans and reachability results.
