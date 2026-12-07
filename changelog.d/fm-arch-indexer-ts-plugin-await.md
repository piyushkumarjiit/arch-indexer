type: fixed

Awaited TypeScript calls such as `await apiRequest<T>(...)` now record a call edge to the awaited function, so callers, refs, and flow traces include them.
