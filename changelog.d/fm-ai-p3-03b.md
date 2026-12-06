type: changed

`arch-indexer index` now automatically indexes multi-module Maven repositories (a root or 1-level-nested `pom.xml` with `<modules>`) with a single scip-java run at the reactor root, falling back to per-module runs for anything that run misses. Pass `--no-maven-reactor` to keep the previous one-run-per-module behavior.
