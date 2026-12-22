type: changed

`trace ingest --from-runtime-db` now builds a runtime overlay from the secret-masked spans `debug listen` recorded locally, and `debug listen --max-spans` (default 50,000) caps how many spans `runtime.db` keeps. The 10% match threshold for `trace ingest` now counts only code, route and peer matches, so overlays matched by service name alone are rejected, and the overlay records per-tier `join_stats`.
