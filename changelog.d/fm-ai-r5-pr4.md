type: fixed

FastAPI and Flask route decorators whose path is a module-level string constant, defined locally or imported from another in-repo module, now record that path instead of `/`. TypeScript imports from barrel files (`index.ts` with `export { X } from './x'`, `export * from './x'` or `export * as ns from './x'`) now link calls to the module that defines the symbol, following up to three re-export hops, so `refs` and flow traces show call edges that were missing before and `check-arch` no longer reports the affected entrypoints as orphans.
