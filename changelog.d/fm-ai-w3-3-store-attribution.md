type: added

`arch-indexer` now attributes local filesystem access as a `ds:filesystem` data store, covering Node `fs`/`node:fs`, Bun file APIs, Python `open`/`pathlib`/`os`/`shelve`/`aiofiles`, Go `os` and `net/http` file serving, and Rust `std::fs`/`tokio::fs`. Embedded SQLite through `bun:sqlite`, `rusqlite` and PocketBase is now detected as a SQLite data store. Calls to in-repo store wrapper classes and to module-level store singletons now carry the wrapped data store's edges to their callers.
