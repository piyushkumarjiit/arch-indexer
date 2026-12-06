type: fixed

Types whose names end in `Record` (for example `AuditRecord`) are now classified as `dto_record`. A nested `Builder` or `<Parent>Builder` class inside a DTO/record or entity type is classified as `dto_record` too, so in `docs/graph.json` calls to these types are tagged `metadata.signal: noise` instead of `arch`.
