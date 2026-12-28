type: added

Fastify: a login hook added by a `fastify-plugin` plugin now counts for the routes and plugins registered after it in the same app, in the order Fastify loads them. Routes added before that plugin, or set up inside a condition or helper function, are not marked protected by it.
