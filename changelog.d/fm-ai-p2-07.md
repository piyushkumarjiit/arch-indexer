type: added

`docs/graph.json` now links Spring `publishEvent(...)` calls to the matching `@EventListener` methods with `publishes` edges, and async job submissions (`submit`, `enqueue`, `dispatch`, ...) to the handler registered for the same job ID with `calls` edges. Outbound HTTP calls, health checks, and Compose `environment:` URLs that reach a Compose service built from this repository now link straight to that service's HTTP entrypoints instead of an `ext:host:` or `ext:cfg:` sink.
