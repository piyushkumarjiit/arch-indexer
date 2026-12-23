type: added

Indexing now detects more outbound HTTP calls as external sinks, including pycurl, aiohttp, urllib3, undici, node-fetch, ureq, RestSharp, Flurl, Go OAuth2 token exchanges, and Go `http.Client.Do` requests. Calls made through small in-repo HTTP helper functions are now attributed to the caller's concrete host, and URLs inside Python docstrings and `>>>` doctest lines are no longer treated as host bindings.
