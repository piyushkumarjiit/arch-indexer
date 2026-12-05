type: internal

Every read of the `entrypoints` table now goes through a typed read boundary in `arch_indexer/core/entrypoints.py`, so `query`, `graph`, `callgraph`, `planner`, `reach`, `describe`, the bundle export and the runtime join no longer build their own SQL for that table.
