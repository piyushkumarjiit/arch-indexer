type: internal

The `viewer-app` lint step in `.factory/gates.yaml` now runs `npm ci` before `npx --no-install tsc --noEmit`, so gate runs use the locked TypeScript compiler instead of npx fetching an unrelated `tsc` package.
