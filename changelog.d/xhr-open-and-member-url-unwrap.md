type: fixed

Added closure-aware `XMLHttpRequest.open(method, url, ...)` frontend `api_call` extraction in `typescript_plugin.py` (walking enclosing lexical scopes for `new XMLHttpRequest()` bindings or `XMLHttpRequest` type annotations) and enabled 1-hop member-expression URL helper unwrapping (e.g. `this.buildEndpoint(...)`) in both `_unwrap_single_arg_call` and `js_url.py`.
