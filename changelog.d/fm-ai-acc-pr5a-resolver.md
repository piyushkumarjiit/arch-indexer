type: added

Added `arch_indexer.core.auth_resolver` as a shared login guard resolver using an anonymous-caller replay interpreter with a TypeScript/JavaScript Tree-sitter reader (Class B analysis and Class C fallback; Class A library table deferred to PR 5b per the spec size valve). Not yet wired into framework plugins, so route outputs are unchanged; once wired, existing indexes will need one `--force-full` run to pick up the new results.
