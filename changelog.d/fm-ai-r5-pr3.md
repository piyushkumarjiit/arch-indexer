type: fixed

Production code no longer resolves calls to functions or classes defined in test files, and callback `registers` edges from production code no longer point at test symbols unless `--include-tests` is passed. Local variables and parameters that share a name with an in-repo symbol are no longer mistaken for references to it. The `--ai-audit` unwired-handler check no longer treats a bare import as wiring a handler.
