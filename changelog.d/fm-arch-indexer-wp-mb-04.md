type: changed

`check-arch` and `check-mermaid` now accept `--cache-dir`. `check-arch` no longer reports a Vite app's entry module, its tool config or a data-only package as dead, nor outbound frontend callers as orphan entrypoints. `index` leaves the repository's own Compose services out of the `svc:*` sidecars while keeping upstream services such as `nginx`, and encoding names such as `utf8` no longer appear as shared `res:path:*` resources.
