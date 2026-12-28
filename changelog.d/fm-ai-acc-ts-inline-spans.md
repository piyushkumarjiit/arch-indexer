type: fixed

Hono routes whose handler is written inline inside the route call, on an app that is mounted under another router (for example one made with `createFactory().createApp()`), now report the handler's own line and name instead of pointing at the start of the app chain. When two files share the same module name, each inline handler keeps a name unique to its file.
