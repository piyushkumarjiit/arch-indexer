type: added

Record refusal file:line in `entrypoints.auth_evidence` for TypeScript routes (preserving order with `auth_symbols_json` and storing `""` when no real line is available), carry refusal lines through cached Hono guard results, and widen incremental re-indexing across units when a guard file or symbol changes.
