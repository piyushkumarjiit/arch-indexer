type: fixed

Python symbols are now named from the source roots your project declares (for example `[tool.setuptools]`, Poetry, Hatch, uv, Ruff or Pyright settings), falling back to the directories your imports actually resolve from, and modules with the same name under different roots keep distinct path-based names. `def`, `refs`, `reach`, `blast_radius` and `flow_trace` now accept Go symbols spelled with their `go.mod` import path, including nested modules and `(*Type).Method` receivers. The benchmark scorer no longer counts outbound frontend `api_call` rows as inbound non-HTTP entrypoints.
