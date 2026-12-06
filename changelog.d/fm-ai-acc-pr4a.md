type: added

`arch-indexer entrypoints` now reports FastAPI and Starlette startup and shutdown handlers (`lifespan=`, `@app.on_event` and `app.add_event_handler`) as `event` entrypoints. A module-level or `__main__` `argparse` command no longer reports the module name as its `symbol_fqname`, and lifecycle handlers and calls defined inside an app factory function now resolve to their nested definitions.
