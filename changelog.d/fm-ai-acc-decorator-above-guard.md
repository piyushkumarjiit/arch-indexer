type: fixed

Python routes (Django, Flask, Quart, Sanic, and aiohttp) are no longer shown as `protected` when an outer decorator or Django URLconf wrapper above the login guard may skip, undo, or mutate the guard's refusal, and Sanic and aiohttp routes no longer trust middleware by name alone. Existing indexes need one `--force-full` run to pick up the new results.
