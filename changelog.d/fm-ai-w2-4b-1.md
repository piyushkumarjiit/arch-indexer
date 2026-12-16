type: added

Indexing now parses `.proto` service RPCs with `option (google.api.http)` (including `additional_bindings` and `custom` HTTP verbs), normalizes AIP-127 path templates to match OpenAPI canonical keys without duplicates, and emits HTTP entrypoints only for services with verified server wiring or existing HTTP route corroboration.
