type: internal

Moved the shared primitives (config, toolchain, store, bundle, parts, rules, Mermaid and module helpers) into the `arch_indexer.core` leaf layer so the package no longer has import cycles; every former top-level module path still imports because it is now a thin `sys.modules` shim, and `arch_indexer/scip.py` shims `arch_indexer/plugins/scip.py`.
