type: added

`arch-indexer assemble` now runs `check-style` alongside `check-citations` and `check-mermaid`, controlled by `--style-gate {off,advisory,error}` or `[style] gate` in `.arch-indexer.toml` (defaulting to `advisory`). In `error` mode, failing style checks retain worker drafts and exit `3`; in `advisory` mode, the style compliance table is printed without failing the build.
