type: fixed

Tier 2 TypeScript/JavaScript indexing now records React JSX component usages such as `<UserCard />` or `<Ui.Button>` as calls to the component, records a relative dynamic `import('./module')` as an import of that module, and resolves `this.method()` inside a class method to that class's own method. Plain `.js`, `.mjs` and `.cjs` files are now parsed with the JSX-aware grammar, so JSX in them no longer breaks parsing.
