type: added

The MCP `flow_trace` tool now drops calls to unresolved external callees such as Python builtins (pass `include_external: true` to keep them). TypeScript/JavaScript indexing now records React Router and Next.js page routes as `spa_route` entrypoints and React render roots such as `createRoot(...).render(<App />)` as `ui_root` entrypoints, so frontend code has roots for reachability and orphan checks.
