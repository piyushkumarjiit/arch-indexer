type: fixed

TypeScript bare external calls imported via ES named imports or CommonJS destructured `require` (such as `drizzle(...)`, `mariadb`'s `createPool(...)`, and renamed `node:fs` imports like `import { writeFileSync as save } from "node:fs"`) now resolve to package-qualified `symbol_fqname` values and receive their datastore edges.
