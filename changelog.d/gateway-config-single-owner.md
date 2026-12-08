type: fixed

`vite.config.*` and `next.config.*` gateway config files are now owned exclusively by `infra:root` (excluded from `TypeScriptPlugin.detect()` and `detect_repo_files()["typescript"]`), preventing alternating incremental runs from purging `infra_artifacts` in Tier 1 and Tier 2. `indexer.py` also deterministically deduplicates cross-unit file claims during unit discovery with a stderr warning.
