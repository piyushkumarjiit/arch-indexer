type: fixed

Renaming a TypeScript/JavaScript database client variable no longer drops its data store: chained calls such as `store.user.findMany()` on a `new PrismaClient()` are now attributed to `ds:prisma` whatever the variable is called. The same applies to delegate calls on other client handles, such as `queryRunner.manager.find()`.
