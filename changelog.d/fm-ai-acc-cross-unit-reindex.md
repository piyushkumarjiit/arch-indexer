type: fixed

An incremental `index` run now gives the same results as a `--force-full` run when a Python or TypeScript file's declared types change. Callers in other parts of the same repository that import the file, directly or through other files, are re-indexed, so they no longer keep links to the old type until the next full run.
