type: added

`arch-indexer` now detects Rust datastore and external-service calls, including `sqlx` (labelled PostgreSQL, MySQL or SQLite by backend), `sea-orm`, `reqwest`, `redis`, `mongodb`, `lapin`, `lettre` and the AWS S3, DynamoDB and SQS SDKs. A call is classified only when its crate is declared as a dependency in the calling crate's `Cargo.toml`, including dependencies inherited from the workspace.
