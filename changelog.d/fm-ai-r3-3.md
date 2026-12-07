type: changed

`index` now caps the default Node and JVM heap on hosts with 32 GB of RAM or less and splits it across `--max-parallel-units` workers, unless you set the heap explicitly. Tier 2 parsing runs in parallel, and each run prints its peak memory use as a `Peak RSS` line and records it as `peak_rss_mb` in `master-index.json`.
