type: fixed

Symbol lookups now resolve qualified names that carry extra leading package or folder segments when exactly one symbol matches. In TypeScript, methods of object literals returned by factory functions are indexed as symbols, and calls through Fastify instance properties registered with `fastify.decorate` (or typed with `ReturnType<typeof factory>`) now resolve to those methods.
