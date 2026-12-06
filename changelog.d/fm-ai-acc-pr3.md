type: fixed

`check-arch --ai-audit` and the MCP `dead_routes` tool report fewer false positives: frontend calls to external origins and health-style routes (`/healthz`, `/livez`, `/readyz`, `/ping`) are skipped, parameter-only frontend routes move to a new `unresolved_fe_routes` list, and parameterized frontend routes that match backend routes are no longer reported as dead. When a repo has no in-repo frontend callers, unwired handlers are no longer reported, and a new `limitations` list explains why.
