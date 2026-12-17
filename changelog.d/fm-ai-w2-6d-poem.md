type: added

Indexing now detects Rust Poem HTTP routes from `poem::Route::new()` / `Route::default()` builders (`builtin:routes.poem`), including `.at(path, method_spec)` and `.nest()` / `.nest_no_strip()` sub-router mounts.
