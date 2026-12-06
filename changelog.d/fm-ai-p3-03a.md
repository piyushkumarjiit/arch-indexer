type: added

`arch-indexer toolchain prime` now handles repositories whose Maven projects sit one directory below the root: when the root has no `pom.xml` or Gradle build file, each immediate subdirectory with a `pom.xml` is primed in name order, stopping at the first failure.
