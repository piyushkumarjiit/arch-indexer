type: added

Add `arch-indexer doctor`, which reports toolchain status plus repository dependency readiness (`node_modules`, Python venv, `go.mod`, Maven/Gradle) with one-line fix commands. `arch-indexer init --index` now downloads missing SCIP indexers by default before indexing; pass `--offline` to skip downloads.
