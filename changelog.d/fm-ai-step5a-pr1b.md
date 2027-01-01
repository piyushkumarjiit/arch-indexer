type: changed

`arch-indexer mcp` (`serve_stdio`) now also defaults `entrypoints` to `format="compact"` and returns decoded multi-line UTF-8 text in `content[0].text` with row-granular token budgeting (`max_tokens` 200..16000, default 12000), `offset` pagination, `limit` up to 2000, and inline auth/provenance/conflict/staleness headers. Breaking change for stdio clients running `json.loads(content[0].text)` on `entrypoints`: pass `format="json"` (or use `ReadOnlyMcpHandlers`, which retains `default_format="json"`).
