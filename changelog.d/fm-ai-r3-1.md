type: changed

`arch-indexer query reach` and the `arch-indexer mcp` `flow_trace`, `refs`, `reach` and `blast_radius` tools answer faster on large indexes. `arch-indexer index` now stores callback registrations with the other call edges, so the MCP `reach` and `blast_radius` tools now follow callback registrations the way `query reach` already does. Re-run `arch-indexer index` to get the speedup.
