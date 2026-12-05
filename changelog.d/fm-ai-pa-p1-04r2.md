type: fixed

Boundary edges are now emitted only from real method calls in every language: constructor calls, struct literals, package qualifiers, type references, decorators, field reads and assignment writes still record evidence but no longer create an edge, so a `JdbcTemplate` construction or a Go package import adds no datastore edge. JPA `criteria` queries, Spring Data auditing listeners and declarative SQLAlchemy `Column`/`ForeignKey`/`Index`/`*Constraint` builders no longer count as datastore usage, while `MetaData.create_all`/`reflect` and `Table.create` still produce store edges.
