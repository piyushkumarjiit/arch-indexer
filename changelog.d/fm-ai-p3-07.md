type: added

New `arch-indexer mcp [--repo <path>]` command runs an optional, read-only MCP server over stdio so coding agents can query the persisted index (`def`, `refs`, `reach`, `blast_radius`, `flow_trace`, `architecture_violations`, `dead_routes`). It opens no network listener and makes no LLM calls.
