type: fixed

Python: build a per-parsed-file iterative AST map for parent nodes, enclosing function names, enclosing scopes, and role-context flags so indexing expressions with hundreds of chained calls scales linearly instead of quadratically.
