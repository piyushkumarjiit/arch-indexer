type: fixed

`arch-indexer index` no longer crashes with `RecursionError: maximum recursion depth exceeded` when a source file contains a very long binary expression (such as 1,000+ `+` terms).
