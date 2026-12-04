type: fixed

Frontend `fetch` callers now resolve a URL and method passed through a single-argument helper, so `fetch(apiUrl('/api/v1/x'), withCsrf({ method: 'POST' }))` links to the backend route instead of a placeholder `fetch` caller. Route matching keeps path parameters such as `/api/items/${item?.id}` and templates with a conditional query suffix, no longer links a call to a route on one shared literal segment, and gives each backend route a `confidence: "ambiguous"` edge when several routes share the same method and path instead of dropping the call.
