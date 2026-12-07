type: changed

For Python files with an `if __name__ == "__main__":` block, the `docs/graph.json` call graph, `query flow-trace` and `query reach` now link the `__main__` entrypoint to the file's module-level code through a `boots` edge. Calls made at module top level are therefore reachable from that script's entrypoint.
