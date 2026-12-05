type: changed

References and unresolved references in `index.db` now also record a nullable `ref_role`, the Tree-sitter AST role of each occurrence, and Tier 1 indexing derives `ref_kind` from it where the role is unambiguous, so some references previously stored as `read` are now `type` references (for example a Go package qualifier or a struct-literal type) while a call inside a decorator stays a `call`. An existing v2 index database gains the new column in place without a rebuild.
