type: added

Java Spring indexing now records one route per path and per HTTP method when a mapping annotation lists several paths or `method` values, and controllers inherit the class-level `@RequestMapping` prefix of their superclass. Spring WebFlux functional routes (`RouterFunctions.route()`) and Spring Cloud Gateway YAML `Path` predicates are now indexed as HTTP routes.
