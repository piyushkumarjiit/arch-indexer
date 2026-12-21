type: fixed

TypeScript store singletons such as `export const db = new Database("app.db")` now carry their data store edge to code in other files that calls `db.query(...)`, on both Tier 1 (SCIP) and Tier 2 indexes. Calls through a default or namespace import such as `import * as nfs from "node:fs"` followed by `nfs.writeFileSync(...)` are now attributed to the `ds:filesystem` data store. A SQL client created with an explicit dialect, such as `new DataSource({ type: "postgres" })`, no longer also adds a generic ORM data store edge.
