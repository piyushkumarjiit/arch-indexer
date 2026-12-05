type: internal

Moved datastore/sink boundary collection, repository-store inference and Java send-wrapper attribution out of `graph.py` into the new `arch_indexer.core.boundaries` leaf module; `graph.py` re-exports the same helpers, so callers and graphs are unchanged.
