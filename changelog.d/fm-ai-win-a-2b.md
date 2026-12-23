type: fixed

TypeScript and JavaScript reachability analysis now resolves dynamic class-registry method dispatches (`this.registry[key].method(...)` and module-level object/Map registries) and callback-table property references (`for (const job of jobs) { new Cron(..., job.jobFunc); }`), and the reach benchmark matcher now recognizes `<framework>:<event>` and `<file>:<symbol>` entrypoint labels.
