type: feat

Detect Next.js App Router API routes (`app/**/route.{ts,tsx,js,jsx}`, supporting `export async function VERB`, `export const VERB = ...`, and `export { handler as VERB }`, stripping `(group)` and `@slot` segments, and normalizing `[id]`/`[...slug]`/`[[...slug]]` to `{id}`/`{slug}`) and `pages/api/**/*.{ts,tsx,js,jsx}` default exports (`ANY`) as `http` entrypoints when gated on a Next.js project.
