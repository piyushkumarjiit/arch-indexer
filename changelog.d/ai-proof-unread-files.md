type: added

Record unreadable files, unreadable directories, and tree-sitter syntax-error lines during indexing (`meta["unread_files_json"]`) and secret scanning, and surface `unread_files`, `files_not_checked`, `not_run`, and `public_mutating_routes_in_files_without_login` in AI audit reports, text output, SARIF notifications, and bundle health without changing `summary` keys or `coverage_diagnostics`.
