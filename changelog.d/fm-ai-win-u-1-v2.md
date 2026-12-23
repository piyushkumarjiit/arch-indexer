type: added

`docs/arch/overview.json` now includes a `health` section with the AI-audit findings (unprotected mutating routes, dead frontend routes, unwired handlers, masked potential secrets) and module dependency cycles, plus the `coverage_diagnostics` list, so the viewer can show them without rerunning `check-arch`.
