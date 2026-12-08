type: fixed

TypeScript HTTP calls whose URL is wrapped in an `as`, `satisfies`, angle-bracket or non-null `!` type assertion now resolve to their route and link to the matching backend handler. A call through an in-repo HTTP client wrapper whose template URL ends with a separately declared query-string variable (for example ``const q = `?page=${p}`; api.get(`/items${q}`)``) now links to the `/items` route instead of treating the query as an extra path segment.
