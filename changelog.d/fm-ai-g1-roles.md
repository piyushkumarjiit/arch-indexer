type: fixed

Java records are now classified as `dto_record` even when the SCIP indexer reports them as plain classes. In `docs/graph.json`, `calls` edges to JPA entities and to read-only configuration accessors or fields are now tagged `metadata.signal: noise`, while calls that construct or mutate configuration stay `arch`.
