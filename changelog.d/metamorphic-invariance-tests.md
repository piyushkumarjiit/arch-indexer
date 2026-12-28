type: added

Add semantic metamorphic invariance tests (`tests/test_metamorphic_invariance.py`) verifying that harmless edits (alpha-renaming local names/guards/handlers, reformatting, and moving helpers across modules) preserve routes, handlers, login status, and data stores across Python and TypeScript/JavaScript fixtures, pinning the `PrismaClient` alias token-matching fault with `pytest.raises`.
