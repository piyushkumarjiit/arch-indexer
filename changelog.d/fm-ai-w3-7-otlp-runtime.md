type: added

New `arch-indexer debug listen` command runs a passive local OTLP/HTTP collector (default `127.0.0.1:4318`) or ingests an NDJSON trace file, storing secret-masked spans in the repository cache. When recorded spans exist, the MCP server also offers read-only `runtime_spans` and `runtime_summary` tools to query them.
