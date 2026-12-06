type: added

`.arch-indexer.toml` now accepts `[sidecars]` and `[external_sinks]` tables that map outbound HTTP calls to a named `svc:*` sidecar or `ext:*` sink by config key, environment variable, host, symbol or file. These overrides take precedence over automatic configuration wiring, and the matching edges are recorded with `confidence: "config"` in `docs/graph.json`.
