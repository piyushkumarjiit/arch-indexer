type: fixed

Express, Hono and Fastify router mounts now compose through the shared `MountGraph` across files, `require()`, `import()`, and multiple parent mounts, emitting one route per mount location. Imported Hono handlers resolve by exact file and symbol, Hono trailing-slash markers no longer collide with unknown prefixes, and routes whose path beginning cannot be read are marked `confidence=partial` with `not_determined` login status.
