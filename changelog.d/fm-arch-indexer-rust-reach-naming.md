type: fixed

Rust crates that point a `[lib]` or `[[bin]]` target at a custom directory (for example ripgrep's `crates/core/main.rs`) are now indexed as their own unit, and their symbols are named after the target, such as `rg::main`, instead of the package name. Reach queries for those symbols now resolve.
