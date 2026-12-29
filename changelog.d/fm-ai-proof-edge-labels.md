type: added

Add deterministic `edge_proof` and `def_proof` labels in `core/proof.py` with top-level `proof_tier` and per-row `proof` exceptions in MCP and CLI `def`, `refs`, `reach`, and `blast_radius` answers. Restrict `graph.py` `add_edge` `confidence: "exact"` to compiler-indexed call edges with known callees, stop `core/bundle.py` from inventing `builtin:` rule IDs or `"exact"` confidence, and persist repo-authored `[[rule]]` entries as `repo:<id>` (displayed as `human:<id>`).
