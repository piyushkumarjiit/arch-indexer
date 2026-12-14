type: fixed

Skip URL literals in non-outbound contexts when binding `ext:host:*` sinks in `arch_indexer.graph`, preventing false-positive external host sinks: Python lowercase string predicates (`startswith`, `endswith`, `removeprefix`, `removesuffix`) are now skipped, and `==`/`!=`/`in`/`not in` comparison contexts are skipped in all scanned source languages. URL literals iterated by `for ... in` loops and comprehensions still bind their hosts.
