type: added

Fastify HTTP routes (`<inst>.get/post/put/delete/patch/head/options/all` and `<inst>.route({ method, url, handler })`) are now detected as HTTP entrypoints in the TypeScript plugin for `fastify()` instances, `FastifyInstance` / `FastifyPluginAsync*` / `FastifyPluginCallback*` typed parameters, and `fastify-plugin` wrappers, including `@fastify/autoload` directory prefixing (`dir`, `options.prefix`, `dirNameRoutePrefix`, and `export const autoPrefix`).
