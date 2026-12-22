type: changed

TypeScript indexing now follows calls through constructor-injected and typed class fields (including optional `this.svc?.call()` chains and fields inherited from base classes), and indexes abstract and interface method signatures as symbols. A top-level async IIFE that boots a server is now reported as a `main` entrypoint, so calls made during startup count toward reach.
