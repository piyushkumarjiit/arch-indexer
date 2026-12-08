type: added

Docker Compose `environment:` entries whose URL- or host-named key holds a bare sidecar service hostname (such as `QDRANT_HOST: qdrant`) now bind that sidecar service in `docs/graph.json`. Python HTTP calls that read URLs or hosts from Pydantic `BaseSettings` (or `*Settings`) attributes, `@property` getters, singleton instances, import aliases, `self.<attr>` assignments or module-level aliases (including one-hop same-file helpers) now link directly to the matching sidecar or configured external sink instead of staying generic `ext:http` calls.
