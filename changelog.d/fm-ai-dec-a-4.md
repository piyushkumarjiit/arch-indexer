type: fixed

Python functions decorated with `litestar_queues` `@task` are now reported as queue consumer entrypoints, or as cron entrypoints when the decorator sets `cron=`. Calls such as `service.create(...)` on an advanced-alchemy `RepositoryService` subclass now reach its `to_model_on_create`/`to_model_on_update`/`to_model_on_upsert` hooks, and imports that rely on `[tool.pytest.ini_options] pythonpath` in `pyproject.toml` now resolve to the project's own modules.
