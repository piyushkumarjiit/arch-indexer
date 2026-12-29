type: fixed

Extended cross-unit incremental re-indexing (`_promote_impacted_dependents`) so that when a Python or TypeScript file's `api_hash` changes (or has no stored hash), files in other units that import it directly or transitively via stored `references` and `unresolved_refs` import rows are also re-indexed, keeping `graph.json` and stored links identical to `--force-full` while preserving the fast path on no-change and body-only edits.
