type: fixed

Added Tier-2 TypeScript `tsconfig*.json` (JSONC) `baseUrl`, `paths`, `extends`, and `references` alias resolution across static imports, dynamic `import()`, barrel re-exports, and module singletons, and prevented resolved in-repo alias specifiers from being emitted as external `import` facts or `unresolved_refs`.
