type: fixed

Java annotation references are now classified as `type` or `read` from Tier-2 tree-sitter annotation spans instead of `call`, non-call Java boundary references emit evidence only, and `builtin:hibernate` excludes `org.hibernate.validator` via `match.exclude`.
