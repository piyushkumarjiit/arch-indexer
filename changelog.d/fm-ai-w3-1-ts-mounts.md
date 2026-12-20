type: fixed

Express route prefixes are now resolved across files when routers are mounted through barrel re-exports, CommonJS exports, aliased exports, or `readdirSync` directory loops. Chained routers (`Router().get(...)`, `app.route(path).get(...)`) and route paths built from imported string constants, concatenation, or template literals now produce correctly prefixed routes.
