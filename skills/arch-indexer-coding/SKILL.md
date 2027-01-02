---
name: arch-indexer-coding
description: Load when exploring, debugging, or modifying code in a repository indexed by arch-indexer to look up definitions, callers, reverse reachability, entrypoints, and call flows via the local CLI instead of reading docs/graph.json or grepping blindly.
---

Use `arch-indexer query` (`<repo>` is optional inside an indexed repo; add `--json` for structured output).

## Recipes
- Find definition: `arch-indexer query def <symbol>`
- Find code by keyword: `arch-indexer query search "<words>"`
- Impact of changing a method: `arch-indexer query refs <symbol> --kind call`
- Who reaches X from entrypoints: `arch-indexer query reach <symbol>`
- List entrypoints (find <id>): `arch-indexer query entrypoints --kind <kind> --grep <text>`
- Bounded forward trace: `arch-indexer query flow-trace <id> --depth 6`
- Symbols in a file: `arch-indexer query file-symbols <rel-path>`
- Module overview: `arch-indexer query module-summary <module>`
- Architecture map: `arch-indexer query arch-map`
- Unit tiers & fallbacks: `arch-indexer query units`

## Symbol forms
- `Owner.method`, `Owner#method`, `Owner::method`, `Owner.method(Type)`, `path/File.java:LINE`

## Trust & flags
- Interface/supertype callers: pass `--via-dispatch` on `refs`; `# overrides ...` flags hidden supertype callers.
- Tier-2 fallback: `# matched by name` on `refs` means receiver types were unresolved.
- Completeness: `dispatch dropped` on `reach` means a high-fanout interface was capped, so callers through it may be incomplete.
- Truncation: `Warning: showing N of M ...` on stderr means raise `--limit` / `--max-chains` or narrow filters.

## Don'ts
- Do not read `docs/graph.json` or `docs/arch/**` (viewer/doc bundles, not query inputs).
- Do not run `arch-indexer index` unless asked; `<repo>` is optional inside an indexed repo.

## MCP & audit
- Local read-only stdio MCP server: `arch-indexer mcp --repo <path>`
- Wire MCP configs: `arch-indexer init <repo>`
- Advisory AI-code audit: `arch-indexer check-arch <repo> --ai-audit`
