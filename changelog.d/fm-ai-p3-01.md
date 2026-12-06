type: added

`e2e/` directories are now left out of indexing and every architecture output by default, even with `--include-tests`. A new `[scope]` table in `.arch-indexer.toml` excludes more paths with `exclude_globs` or `exclude_scripts = true`, and brings any path back with `include_globs`.
