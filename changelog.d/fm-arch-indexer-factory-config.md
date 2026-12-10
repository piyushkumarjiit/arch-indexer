type: internal

`.factory/gates.yaml` now leaves test files and `benchmarks/keys/**` out of the 600-line diff cap, and the new `.factory/accepted-risks.yaml` records the known sqlite3 raw-query SAST false positives and the `key_sha256` checksum secrets false positive in `benchmarks/corpus.toml`.
