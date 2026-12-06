type: fixed

The `fetch`/`axios` call inside an in-repo frontend HTTP wrapper, including an object-literal client method, no longer adds a spurious `ext:http` sink edge to `docs/graph.json`; the wrapper's call sites are linked to the matching backend routes, directly or through a gateway prefix, instead.
