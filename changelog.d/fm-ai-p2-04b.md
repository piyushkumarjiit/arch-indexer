type: added

Outbound HTTP calls whose URL comes from a Spring `@Value` property, an environment variable, or a referenced `@ConfigurationProperties` bean now link to the matching Compose sidecar (`svc:*`), or otherwise to a named `ext:cfg:<key>` sink, with `confidence: "config"` in `docs/graph.json`, instead of the generic `ext:http` sink.
