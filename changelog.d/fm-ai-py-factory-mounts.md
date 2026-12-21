type: fixed

Python routes mounted inside an app-factory function, such as aiohttp `app.add_subapp("/prefix", sub)` in `make_app()` or FastAPI `include_router(router, prefix=...)` in `create_app()`, are now reported with their mount prefix instead of without it.
