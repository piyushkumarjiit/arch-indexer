type: added

`arch-indexer` now detects Rust entrypoints, including `fn main()` CLI entrypoints and HTTP routes for Axum (`Router` `.route`/`.nest`/`.merge`) and Actix-web (`#[get]`–`#[route]` attributes, `App`, `web::scope`, and `web::resource`). Axum path parameters (`:id`, `*path`) are normalized to `{id}`/`{*path}`, route prefixes propagate across nested scopes, local variables, helper functions, and `HttpServer::new` closures, and `#[cfg(test)]` items are excluded.
