type: changed

`query reach` now walks the persisted call edges with indexed lookups from the target outward instead of building the whole call graph first, so it answers much faster on large repositories with the same chains and dispatch-dropped report.
