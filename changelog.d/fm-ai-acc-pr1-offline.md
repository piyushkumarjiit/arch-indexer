type: fixed

Keep `arch-indexer index --offline` and benchmark runs (`--tier2-only`) off Rust/C# compiler indexers (`rust-analyzer`, `scip-dotnet`) by returning `offline_unsupported` in `run_scip_tool_tier1` when `offline` is set, adding `--tier2-only` to `index` (rejected with `--strict-tier1` / `--strict-tier1-any`), and wiring `--offline --tier2-only` plus `unit_tiers` verification into `bench/run.py`.
