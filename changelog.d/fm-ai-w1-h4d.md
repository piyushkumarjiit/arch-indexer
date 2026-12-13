type: added

Next.js App Router API routes (`app/**/route.*`) and Pages Router API routes (`pages/api/**`) are now detected as HTTP entrypoints, with route groups, parallel slots and private `_folders` handled and dynamic segments such as `[id]` and `[...slug]` normalized to `{id}` and `{slug}`. Next.js routes are now resolved from the Next.js project directory, so directories named `app` or `pages` elsewhere in the path no longer shift page or API routes.
