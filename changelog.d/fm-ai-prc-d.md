type: added

Added a reusable GitHub Actions workflow, `.github/workflows/pr-check.yml`, that runs `arch-indexer pr-check` on pull requests, uploads the JSON report as an artifact, and creates or updates one sticky PR comment. The comment is still posted when a `fail_on` gate trips, and the workflow never fails the calling job.
