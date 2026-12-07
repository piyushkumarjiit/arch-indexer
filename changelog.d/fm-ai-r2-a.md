type: fixed

`check-arch` no longer reports FastAPI/Starlette `lifespan` and startup/shutdown handlers as orphan entrypoints, and directories named `e2e-*` or `e2e_*` are now excluded like `e2e/`, so they no longer show up as dead modules. A Spring Boot application now links scheduled, event, queue and runner entries in other build units that its component scan covers.
