type: added

`index` now discovers API-gateway and reverse-proxy routes (Spring Cloud Gateway, Nginx `proxy_pass`, Vite `server.proxy` and Next.js `rewrites`) and Spring `server.servlet.context-path`/`spring.webflux.base-path` settings, recording them as `gateway_route` infra artifacts. Frontend calls that only reach a backend through such a prefix or rewrite now link to the backend route with `confidence: "gateway"` in `docs/graph.json` and `query reach`.
