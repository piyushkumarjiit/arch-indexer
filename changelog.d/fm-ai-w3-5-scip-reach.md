type: fixed

Tier 1 (SCIP) indexing now gives symbols in a unit nested under a subdirectory, or under a `tsconfig` in a subfolder, the same fully qualified names as the rest of the index. Entrypoints declared on module-level variables (such as exported route handlers) and entrypoints whose Tier 2 position differs slightly from SCIP's now link to the right symbol. As a result, `query reach` finds call chains through these entrypoints on Tier 1 units.
