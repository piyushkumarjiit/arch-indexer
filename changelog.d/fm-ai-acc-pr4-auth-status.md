type: added

Added explicit route login status (`protected`, `optional`, `public`, `not_determined`) and `auth_status_reason` columns to `entrypoints`, propagated status through FastAPI, NestJS, C#, OpenAPI, inherited SCIP routes, and route rules, surfaced `login_status` across map, inventory, graph, query, OpenAPI export, and AI audit, and split combined HTTP methods (such as `GET,POST`) in inventory, AI audit, and the benchmark scorer. Existing indexes need one `--force-full` run to pick up the new results.
