type: fixed

The Rust plugin now records `pub* use` (including nested groups, `as` renames, `self::`, relative submodule paths, and chained re-exports) and `pub* extern crate` workspace aliases as `symbol_relations` rows with `kind = "reexports"`. `resolve_symbol` resolves exact dotted-prefix chains through `reexports` immediately after exact `fqname` matching, so `query def` and `query reach` find defining symbols for re-exported Rust paths such as `grep_cli::DecompressionReaderBuilder::build`, `grep_searcher::Searcher::search_path`, and `grep_cli::hostname`.
