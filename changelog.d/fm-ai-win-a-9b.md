type: added

C# and Rust units are now indexed with precise Tier 1 SCIP when `scip-dotnet` (with .NET SDK 8.0+) or `rust-analyzer` (with Cargo 1.75+) is installed on the host, falling back to Tier 2 tree-sitter otherwise. `toolchain status` and `doctor` now report the `dotnet` and `cargo` runtimes, both indexers, and whether each detected language runs at Tier 1 or Tier 2.
