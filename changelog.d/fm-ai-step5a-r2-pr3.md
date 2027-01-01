type: added

The `reach` MCP tool now describes itself as a way to find the HTTP routes that reach a function, and accepts an opt-in `format="compact"` that returns concise route lines with the shortest call chain (the default stays `"json"`). `arch-indexer mcp` now returns short `instructions` on `initialize` that point agents to `api_inventory` and `reach(direction="backward")`.
