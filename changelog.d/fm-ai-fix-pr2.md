type: fixed

Gateway configuration files (`vite.config.*` and `next.config.*`) are now owned exclusively by `infra:root` rather than also being claimed by TypeScript units, preventing alternating incremental index runs from dropping extracted gateway routes and infrastructure artifacts. Unit discovery also deduplicates any overlapping file claims across units, keeping the first owner and logging a warning.
