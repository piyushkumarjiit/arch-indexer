type: internal

The benchmark harness (`arch_indexer.bench.run` / `bench.compare`) now scores login detection per route, prints a login breakdown, and with `--waivers benchmarks/waivers.toml` fails any repo whose `http_routes` or `login` recall is below 50% unless a validated waiver covers it (stale waivers also fail); nightly CI now runs the `core_v2` track with waivers.
