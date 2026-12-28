type: fixed

Fixed an uncaught `_Exit` exception when `auth_resolver.py` calls `refuse()` inside an `except _Exit` block (`TypeScriptReader.one_path` and `PythonReader.method`), so an unreadable login check resolves to `not_determined` instead of aborting indexing of the project.
