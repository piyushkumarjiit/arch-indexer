type: changed

Interface dispatch expansion in `graph.json`, `query flow-trace`, and `query reach` now applies `[graph] dispatch_fanout_cap` only when every implementer sits in the interface's own build unit; cross-unit extension points always expand in full.
