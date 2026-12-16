type: added

Added zero-config OpenAPI 3.x / Swagger 2.x route extraction (`core/spec_openapi.py`) and the shared post-merge `RouteSource` hook in `indexer.py` with unit-scoped deduplication, structural handler linking, deterministic prefix composition, per-spec client-only gating, and incremental edit-equivalence.
