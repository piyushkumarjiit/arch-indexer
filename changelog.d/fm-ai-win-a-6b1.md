type: fixed

Indexing now detects more Rust HTTP routes: Axum routes whose method spec is a local `MethodRouter` variable or wrapped in a helper call, `"METHOD /path"` entries in `const` `&[&str]` endpoint tables, and `format!("METHOD {CONST}/...")` route declarations.
