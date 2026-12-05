type: added

`docs/graph.json` now tags every `calls` edge with `metadata.target_role` (the callee's symbol role, such as `service`, `dto_record` or `exception`) and `metadata.signal` (`noise` for DTO and exception accessors, otherwise `arch`), so a reader can tell architecture calls from accessor noise without re-deriving roles. `index` also stores the resolved call edges and those roles in `index.db`, so `query reach` follows persisted edges instead of recomputing them, and an interrupted run leaves those tables empty (falling back to `references`) rather than stale.
