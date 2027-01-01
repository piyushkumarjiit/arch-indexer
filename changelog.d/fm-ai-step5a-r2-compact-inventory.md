type: fixed

Fixed MCP `api_inventory` compact rendering to count only HTTP routes in line-1 auth totals (surfacing non-HTTP rows via `other=<M>`), factored common HTTP directory prefixes into `; base_dir=<prefix>` on `# proof:` when saving at least 200 characters, added a truthful `# action:` guidance line for `api_inventory` (omitted under tight `max_tokens <= 500` budgets), added `estimated_tokens_dense` telemetry, and added a `format="json"` guard description on `API_INVENTORY_SCHEMA`.
