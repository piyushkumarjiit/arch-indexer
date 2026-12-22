type: added

Python projects using python-socketio now get their `@sio.event`/`@sio.on(...)` handlers and `sio.on(...)` calls indexed as event entrypoints, and SAQ jobs listed in module-level variables (including `cron_jobs` and imported lists) are now detected. Reachability also improves for dependency-injected services, module-level singletons, `app["key"]` values and packages imported through their root package.
