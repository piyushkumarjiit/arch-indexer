type: added

TypeScript and JavaScript indexing now records CommonJS `require(...)` imports (relative, path-alias and external packages) and symbols exported through `exports.*` and `module.exports`. Datastore boundaries and cross-file calls are now detected in CommonJS modules.
