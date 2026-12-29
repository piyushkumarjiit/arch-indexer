type: added

JSON answers from `def`, `refs`, `reach` and `blast_radius` now carry a top-level `proof_tier` label, and only rows proven differently carry their own `proof`, so you can see which results a compiler did not prove. Graph edges are marked `exact` only for compiler-indexed calls to known symbols, and the `docs/arch/` bundle no longer invents `builtin:` rule ids or `exact` confidence. Rules from your `.arch-indexer.toml` are now stored as `repo:<id>` and shown as `human:<id>`.
