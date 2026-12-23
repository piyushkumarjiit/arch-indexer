type: internal

Adds a Playwright UI and Visual-Flow benchmark harness (`python -m arch_indexer.bench.ui_bench <repo>`) that checks `flow-viewer.html` paint time over `file://` and `serve`, zero node-card overlap, Visual-Flow steppability, and a frozen set of viewer tasks, and exits 1 if any check fails.
