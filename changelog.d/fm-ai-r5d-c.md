type: fixed

Python calls made on an instance of a class returned by a `Type[Base]` factory function or passed as a `Type[Base]` parameter now resolve to the base class's methods and their overrides. Interface calls whose implementers are registered with a `*register*` decorator now expand to every registered plugin (up to 50) instead of being dropped by `dispatch_fanout_cap`, and unregistered siblings such as archived plugins are no longer reported as reachable.
