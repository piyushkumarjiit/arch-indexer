type: fixed

A Python package that also appears under another source root as a namespace directory (no `__init__.py`, for example a `tests/pkg/` next to `src/pkg/`) now keeps one consistent package name, so imports such as `from pkg import helper` resolve to the right symbol instead of a nonexistent path-based module.
