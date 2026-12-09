type: added

Added the `arch-indexer check-style` command to check documentation (`docs/DESIGN.md`, `docs/USER_GUIDE.md`, explicit `--file` paths, and optionally `docs/arch/descriptions.json` via `--include-descriptions`) against deterministic sentence- and paragraph-length rules (`STYLE-01`, `STYLE-01-outlier`, `STYLE-02`, `STYLE-02-outlier`, `STYLE-03`). Rules are gated by configurable per-rule percentage thresholds (`--max-pct`, `--min-units`, `--advisory`) and a new `[style]` configuration section in `.arch-indexer.toml`.
