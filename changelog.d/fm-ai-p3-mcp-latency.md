type: changed

The `arch-indexer mcp` server now answers repeated `blast_radius`, `flow_trace` and `dead_routes` calls much faster by indexing `graph.json` once per load and reusing derived views until the persisted index, graph or `.arch-indexer.toml` changes. Tool responses are unchanged.
