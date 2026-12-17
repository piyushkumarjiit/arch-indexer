type: added

`graph.json` now lists `coverage_diagnostics` for units whose manifest declares a web framework but that have no extracted HTTP routes, marking each as `framework_detected_no_routes` or `unsupported_framework`. `index` prints them as warnings, `check-arch --ai-audit` reports them under `ai_audit.coverage_diagnostics`, and the new `arch-indexer query coverage` command lists them.
