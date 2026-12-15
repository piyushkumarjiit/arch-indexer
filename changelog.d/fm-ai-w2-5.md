type: fixed

Python module resolution now derives source roots from manifest configuration (`uv.build-backend`, `setuptools`, `poetry`, `hatch`, `ruff`, `pyright`) with an import-matching directory fallback while keeping `stored_module` path-unique across sibling projects. Symbol resolution in `query.py` maps `go.mod` module-path prefixes (including nested modules) to their repository directory before lookup, and the benchmark scorer excludes outbound `api_call` rows from inbound `other` entrypoints.
