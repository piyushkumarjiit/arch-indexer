type: fixed

Python module resolution now derives source roots from manifest configuration (`uv.build-backend`, `setuptools`, `poetry`, `hatch`, `ruff`, `pyright`) with an import-matching directory fallback while keeping `stored_module` path-unique across sibling projects. Symbol resolution in `query.py` strips `go.mod` module prefixes before lookup, and the benchmark scorer excludes outbound `api_call` rows from inbound `other` entrypoints.
