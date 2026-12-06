type: fixed

`arch-indexer dataflow` now honors the repository's `[scope]` table in `.arch-indexer.toml`, so paths matched by `exclude_globs` or `exclude_scripts` no longer contribute entrypoints, target files or stitched dispatch flows, and `include_globs` brings matching paths back into scope.
