type: changed

Indexing no longer slows down sharply on source files that declare thousands of classes. Files larger than 2 MiB are now skipped by the repository datastore scan, and each skipped file is reported in `graph.json` `coverage_diagnostics` as a `file_scan_skipped` record with its size and the limit.
