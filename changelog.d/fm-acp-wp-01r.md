type: fixed

Frontend API callers from JavaScript/TypeScript HTTP client wrappers are now detected only in product source, so tool config files, declaration files and tests no longer seed them, and only an object's `url` property counts as the address. Wrappers layered over another wrapper resolve each call from its own call site, so `graph.json` no longer reports values that are not URLs, such as file paths, as frontend callers.
