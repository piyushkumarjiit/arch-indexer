type: changed

Enforced `fail_on` job failure on install or check failure after sticky comment upsert in `.github/workflows/pr-check.yml`, and archived `pr-check.sarif` alongside the JSON report so callers can upload it to GitHub Code Scanning in a separate job with `security-events: write`.
