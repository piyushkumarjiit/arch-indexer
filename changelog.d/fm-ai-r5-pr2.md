type: fixed

Python files indexed by the Tier 2 tree-sitter fallback now link calls such as `self._helper()`, `cls.build()`, `self.store.upsert()` and `store.upsert()` to the in-repo method they call. The receiver's class is now taken from the enclosing class and its bases, a local constructor assignment, a `self.<attr>` set in `__init__`, a `with ... as` binding or a parameter type annotation. As a result, `docs/graph.json`, `refs` and flow traces show call edges that were missing before.
