type: fixed

Go route extraction now resolves package string `const` declarations and `+` string concatenations, propagates `chi` `r.Mount` and 1-hop mount wrapper prefixes to factory-returned routers and `Routes()` methods, handles chained Gin `Group(...).Use(...).<VERB>(...)` calls, and splits multi-method Gin `Match([]string{...}, ...)` calls into one route entrypoint per HTTP verb.
