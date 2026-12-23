type: internal

Hardened the benchmark regression guard (`arch_indexer.bench.compare`) to fail on any per-category FP-count increase or per-query reach PASS -> FAIL, warn on <50% recall floors and `silent_miss`, and accept `--max-drop-pp` (also on `bench.run`) for strict mode; refreshed the `core`, `rust`, and `csharp` baselines and added a `core_v2` dev baseline.
