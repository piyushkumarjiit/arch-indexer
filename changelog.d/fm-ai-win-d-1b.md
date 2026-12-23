type: added

`arch-indexer serve` now serves a live runtime overlay built in memory from the spans `debug listen` records in the local `runtime.db`, refreshing within about half a second of new spans arriving. It turns on automatically when `runtime.db` exists, or explicitly with `--from-runtime-db`, and `--poll-interval` now accepts fractional seconds.
