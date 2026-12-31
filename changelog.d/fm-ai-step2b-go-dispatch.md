type: fixed

Go routes registered by looping over a dispatch table (a map or slice of path-to-handler entries) or through small wrapper functions around `http.HandleFunc`/`http.Handle` are now extracted, including middleware added by the wrappers. A Go route whose path cannot be resolved, such as one read from an environment variable, is now kept as `/<unknown>` with partial confidence instead of being silently dropped.
