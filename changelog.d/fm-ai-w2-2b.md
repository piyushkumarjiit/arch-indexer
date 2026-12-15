type: fixed

Filter Express `.use()` static/middleware mounts from leaf HTTP entrypoints, compose same-file and cross-file sub-router `.use(prefix, router)` prefixes onto mounted routes, and emit synthetic block symbols (`block_end_line` + `symbol_fqname`) for inline Express route callbacks so `reach` traces through them.
