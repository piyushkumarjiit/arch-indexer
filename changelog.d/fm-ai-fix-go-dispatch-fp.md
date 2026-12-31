type: fixed

A Go route whose path cannot be resolved is now kept as `/<unknown>` only when the path comes from an explicit `os.Getenv` or `os.LookupEnv` lookup, directly or through a local variable assigned from one. Other unresolved paths, such as function parameters or computed values, no longer produce false-positive `/<unknown>` routes.
