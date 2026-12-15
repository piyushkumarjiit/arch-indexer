type: fixed

Preserve forward context (imported and same-package Go files) and widen `partial_reindex_paths` to all same-package siblings of a changed Go file, plus reverse-importing Go files (including under nested `go.mod` modules) when a changed file defines exported symbols or router mounts, during partial Tier-2 indexing, and add `--edit-sample` / `--edit-seed` with return-type mutation checks to `arch_indexer.bench.run`.
