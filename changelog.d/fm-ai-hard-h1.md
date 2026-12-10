type: internal

Adds a deterministic real-world benchmark harness (`python -m arch_indexer.bench.run`) with a pinned corpus manifest in `benchmarks/corpus.toml`, per-repo PASS/FAIL records, and a `--compare` mode that exits 1 only on regressions against a baseline.
