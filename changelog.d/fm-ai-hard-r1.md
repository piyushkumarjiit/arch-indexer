type: added

`arch-indexer` now indexes Rust repositories using Tree-sitter (`tree-sitter-rust`), discovering Cargo crates, workspaces, and standalone `.rs` files while skipping `target/` build directories. It extracts Rust symbols, module hierarchies, `use` and `mod` imports, call and inheritance relationships, and `Cargo.toml` dependencies under the `cargo` ecosystem.
