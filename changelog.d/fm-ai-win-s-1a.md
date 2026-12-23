type: changed

Indexing writes to `index.db` faster by batching SQLite writes and using WAL journaling, so `index.db-wal` and `index.db-shm` files may appear next to it. Each run also records a persist-phase timing breakdown under `persist_profile` in `master-index.json`.
