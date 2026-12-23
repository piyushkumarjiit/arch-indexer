type: added

`docs generate` now works better with local models: a localhost base URL defaults to one worker and a 600-second timeout, and the new `--timeout-s` and `--context-budget` flags tune request timeouts and prompt size. Rate-limit and server errors are retried with backoff, and `--resume` continues an interrupted run without redoing finished packets. Each run records request and token-usage counts in the cache and prints them when it succeeds.
