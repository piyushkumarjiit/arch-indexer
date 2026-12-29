type: added

You can now name sensitive areas for `arch-indexer pr-check` with the optional `sensitive_paths` (path globs) and `sensitive_parts` (part names) lists under `[pr_check]` in `.arch-indexer.toml`. When a pull request changes or reaches one of these areas, the JSON report lists it in `sensitive_areas` and the PR comment adds one `Sensitive areas touched:` line. Nothing is shown when no areas are configured, and findings and exit codes stay the same.
