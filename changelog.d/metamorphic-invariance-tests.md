type: added

Add semantic metamorphic invariance tests (`tests/test_metamorphic_invariance.py`) verifying that harmless edits (alpha-renaming local names/guards/handlers, reformatting, and moving helpers across modules) preserve routes, handlers, login status, and data stores across Python and TypeScript/JavaScript fixtures. TypeScript/JavaScript chained client delegate calls (e.g. `store.user.findMany()` on a `new PrismaClient()`) are now typed by their root binding, so renaming the Prisma client variable no longer drops `ds:prisma`.
