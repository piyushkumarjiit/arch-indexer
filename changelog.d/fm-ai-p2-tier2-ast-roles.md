type: fixed

Python, TypeScript and Go files indexed by the Tier 2 tree-sitter fallback now record a `ref_role` such as `constructor_call` or `method_call` in `index.db` instead of leaving it empty. SQLAlchemy calls such as `Index.create`, `Sequence.create` and `Enum.create` get their `ds:sqlalchemy` edges in `docs/graph.json` again, while constructing schema objects such as `Table(...)`, `MetaData()`, `Text()` or sqlmodel `Field`/`Relationship` no longer creates false data-store edges.
