type: added

Added the `arch-indexer pr-check` CLI subcommand to run base-vs-head architectural diff and blast-radius checks with `--format markdown|json|both`, `--json-out`/`--md-out` output files, and `--fail-on` / `--advisory` exit-code gating. It also includes a sticky GitHub PR comment Markdown renderer with bounded findings tables, collapsible blast-radius details, and a 60,000-character output cap.
