type: fixed

The compact MCP `api_inventory` answer now counts only HTTP routes in its auth totals and reports other entrypoints separately as `other=<M>`. When it saves enough space, it moves the shared directory prefix into a single `base_dir=<prefix>`, and unless `max_tokens` is 500 or less it adds a `# action:` line saying which routes still need a manual auth check. The `format` option now warns against requesting `json` for full inventories.
