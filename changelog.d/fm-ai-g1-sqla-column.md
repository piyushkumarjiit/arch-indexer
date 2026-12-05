type: fixed

`docs/graph.json` no longer draws a `reads` edge from a SQLAlchemy model class to `ds:sqlalchemy` just because the class declares its schema with `Column`, `mapped_column`, `relationship`, `ForeignKey`, constraints or column types such as `String`. These declarations no longer count as SQLAlchemy boundary evidence either, while real database calls such as `Session.execute` or `MetaData.create_all` keep their edges.
