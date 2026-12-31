type: changed

Spring routes without a guard annotation are now checked against the project's `SecurityFilterChain`, `WebSecurityConfigurerAdapter` and `WebSecurityCustomizer` `ignoring()` rules, so they can read `protected` or `public` with the line that proves it instead of always `not_determined`. Rules the indexer cannot read with certainty still leave the route `not_determined`. Existing indexes need one `--force-full` run to pick up the new results.
