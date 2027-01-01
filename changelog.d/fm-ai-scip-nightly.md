type: internal

The nightly `benchmark-nightly` CI job now installs `scip-python` and `scip-typescript`, runs `arch_indexer.bench.scip_conformance` on the core benchmark repos, and uploads the result as the `benchmark-nightly-scip-conformance` artifact.
