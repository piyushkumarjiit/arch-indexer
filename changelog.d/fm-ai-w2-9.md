type: fixed

Classify outbound JS/TS HTTP calls (`fetch`, `axios`, `got`, `ky`) with an absolute non-local literal URL host or inside a non-frontend unit as `ext:host:<host>` external sinks instead of `frontend_caller`/`api_call`, keep relative-URL calls in frontend units as `api_call`, and suppress non-URL `route_or_trigger='axios'` artefacts.
