type: fixed

`docs/graph.json` and `check-arch` no longer treat SQLAlchemy 2.0 declarative helpers such as `column_property`, `deferred`, `synonym`, `validates`, `declarative_base`, `hybrid_property` or `association_proxy` as SQLAlchemy database access. `Sequence.create` now produces a `writes` edge to the SQLAlchemy data store like other DDL calls.
