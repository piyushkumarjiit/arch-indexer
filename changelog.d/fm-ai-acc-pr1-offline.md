type: fixed

`arch-indexer index --offline` no longer hangs on Rust and C# projects: those units now use the Tier 2 tree-sitter parser instead of starting `rust-analyzer` or `scip-dotnet`. A new `index --tier2-only` flag skips every compiler indexer for fast, predictable runs and cannot be combined with `--strict-tier1` or `--strict-tier1-any`.
