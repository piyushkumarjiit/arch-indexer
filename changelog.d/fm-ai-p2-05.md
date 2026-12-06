type: added

`index` now records HTTP entrypoints for Java services built on the JDK `HttpServer`: each `createContext("/route", handler)` call becomes an entrypoint, with one entry per HTTP verb the handler checks against `getRequestMethod()`, or a single `ANY` entry when the handler does not check the verb.
