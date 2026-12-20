type: performance

Replaced the quadratic per-symbol regex scan in `_repository_stores` (`core/boundaries.py`) with a single linear file pass (`_declaration_headers_by_name`) and added a 2 MiB size guard that emits a typed `file_scan_skipped` entry into `graph.json`'s `coverage_diagnostics` so skipped files are never silent.
