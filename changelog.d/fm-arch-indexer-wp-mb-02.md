type: changed

Routes, `main` functions and jobs declared in test files are no longer listed by `query entrypoints` in any supported language, and committed test fixture trees (`tests/fixtures/`, `test/fixtures/`, `__fixtures__/`) are skipped entirely unless `--include-tests` is passed. A root unit of loose Java, TypeScript or Go files without a build manifest now goes straight to the tree-sitter fallback with `fallback_reason=no_manifest` instead of reporting a failed SCIP build, and switching `--include-tests` between runs rebuilds the index once.
