type: added

Entrypoint indexing now detects HTTP routes for Micronaut and Javalin (Java), Rocket (Rust), and Go httprouter, including Rocket `mount` prefixes and Micronaut `@Secured`/`@RolesAllowed` auth guards. Rust symbols now record their attributes in `decorators_json`.
