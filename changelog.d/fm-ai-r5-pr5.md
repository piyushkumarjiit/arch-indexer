type: fixed

`check-arch` no longer reports modules run by `package.json` scripts or Alembic migration modules as dead. Pub/Sub is now detected only from the Google Cloud Pub/Sub client packages, so unrelated names such as Redis `pubsub` are no longer classified as a Pub/Sub queue. The `arch-indexer mcp` server answers `refs` for symbols with no direct callers much faster.
