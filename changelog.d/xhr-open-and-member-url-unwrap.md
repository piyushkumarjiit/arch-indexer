type: fixed

Added closure-aware `XMLHttpRequest.open(method, url, ...)` frontend API caller extraction (matching receivers bound to `new XMLHttpRequest()` or typed `XMLHttpRequest` in an enclosing lexical scope) and enabled 1-hop member-expression URL helper unwrapping (such as `this.buildEndpoint(...)`) for `fetch`, `XMLHttpRequest.open`, and HTTP wrapper URL arguments.
