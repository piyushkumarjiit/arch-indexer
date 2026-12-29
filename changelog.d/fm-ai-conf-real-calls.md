type: fixed

Filter SCIP conformance mentions using tree-sitter call-site positions (when `--repo <source root>` is passed) and normalize `<constructor>` / `__init__` targets to their owning class so constructor links are judged, mentions are reported separately from missed calls, and references whose call status cannot be determined (e.g. inside Rust macros) are kept and reported as `uncertain`.
