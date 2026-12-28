type: fixed

`arch-indexer index` no longer stops with an internal error on a TypeScript or Python project when a login check throws or raises after reading something it cannot follow. That route's login status is now `not_determined`, and the rest of the project is indexed as usual.
