type: added

Added a deterministic `writing_context` term sheet (top symbols, entrypoints, infrastructure env vars, `[style.glossary]`, and README acronyms) to `arch-indexer plan` work packets, configurable via `[style] term_sheet_max_symbols`. Also added the `FACT-01` phantom-identifier check to `arch-indexer check-style` to flag backticked code identifiers in documentation that do not match `index.db` or configured allow-lists.
