type: added

Tier 1 (SCIP) indexing now finds more HTTP routes without any LLM: concrete methods inherit routes and auth guards declared on their interface or base class, route paths built from constants in other files are resolved, and router mount prefixes from `include_router`, `app.use` and `r.Mount` are applied across files.
