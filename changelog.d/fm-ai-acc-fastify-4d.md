type: fixed

Fastify: a route is no longer shown as protected when `disableRequestLogging` is a function, or when a file loads another one by a path that is not plain text, or could swap a function that the login check depends on. Login hooks are now also found through plugins in other files and `decorate`.
