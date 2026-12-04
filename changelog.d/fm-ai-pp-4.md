type: fixed

Boundary rules with `request_calls` now gate edge emission to matching request calls (keeping builders and config as evidence), and raw JDBC is matched narrowly on `java.sql.DriverManager` and `java.sql.Connection` with case-insensitive class-anchored package keys.
