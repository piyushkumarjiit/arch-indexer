type: fixed

Excluded `vendor/` directories by default in repository scope (opt back in via `[scope] include_globs`), skipped minified/bundled JS/TS files at unit discovery and out-of-unit Tier-2 scans with stderr notices, and added `.js`/`.jsx`/`.mjs`/`.cjs` file counting in `detect_repo_files()` while gating `"typescript"` tool activation on `.ts`/`.tsx`/`package.json`/`tsconfig*.json`.
