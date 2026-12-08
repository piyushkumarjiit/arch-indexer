type: fixed

Python code that calls `conn.cursor()` on a database connection passed in without a type annotation (or annotated as `Any`) is now linked to the SQL data store, taken from the DB-API driver the file imports, from a `cursor_factory=` argument (psycopg2), or from the repository's only SQL data store. `docs/graph.json`, `check-arch` and flow traces now show this database access instead of missing it.
