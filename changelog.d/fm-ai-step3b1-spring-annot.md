type: changed

Spring and JAX-RS routes are now marked `protected` only when a `@PreAuthorize`, `@Secured`, `@RolesAllowed` or `@DenyAll` annotation provably refuses callers who are not signed in and the matching method security is switched on; otherwise they read `not_determined`. Protected routes record the line of the guard annotation that proved it. Existing indexes need one `--force-full` run to pick up the new results.
