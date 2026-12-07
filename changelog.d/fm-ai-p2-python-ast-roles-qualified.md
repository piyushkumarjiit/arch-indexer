type: fixed

Qualified Python calls on an imported module, such as `httpx.Request(...)`, `httpx.AsyncClient(...)` or `redis.from_url(...)`, now get the `ref_role` `constructor_call` or `method_call` in `index.db` instead of `unknown`. A bare imported module used as a qualifier outside a call, such as `requests` in `handler = requests.get`, is now recorded as `package_qualifier`.
