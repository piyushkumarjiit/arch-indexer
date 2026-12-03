type: fixed

Infrastructure services that no source file or config site binds are no longer reported as sidecars, so unused Compose services stop appearing in `graph.json`. Sidecar ownership detection no longer reads the git remote, so the graph stays identical across clones of the same code, and an image whose name is an unresolved `${...}` environment expression no longer matches a part or project name.
