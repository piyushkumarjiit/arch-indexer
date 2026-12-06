type: fixed

`docs/graph.json` now wires outbound HTTP calls through `@ConfigurationProperties` Java records and through `@Bean` factory methods that pass `@Value` or configuration-bean settings to the class they create. Compose files now add `depends_on` edges to data stores named by `environment:` database URLs and keep sidecars that depend on other services in the same file, and config files that point at a Compose sidecar now add a `depends_on` edge to it.
