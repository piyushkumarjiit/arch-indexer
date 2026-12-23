type: changed

Indexing runs faster: boundary-rule matching, route-source activation, enclosing-symbol lookup and secret scanning do less repeated work. Re-running `index` on an unchanged repository at the same commit, with the same options, config, specs and framework manifests, now reuses the existing graph and documentation artifacts instead of regenerating them.
