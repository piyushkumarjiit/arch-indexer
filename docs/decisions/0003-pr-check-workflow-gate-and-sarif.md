# Decision: Enforce PR-check workflow gate after comment upsert and archive SARIF

- **Extends:** `docs/decisions/0002-pr-check-comment-on-gate-failure.md`.
- **Status:** Accepted.
- **Problem:** `Install arch-indexer` and `Run arch-indexer pr-check` in `.github/workflows/pr-check.yml` use `continue-on-error: true` so artifact upload and sticky PR comment upsert still run when `--fail-on` exits `3`. Because no subsequent step re-checked `steps.install.outcome` or `steps.check.outcome`, callers passing `fail_on: high|medium|all` received a green GitHub Actions check even when installation failed or the gate tripped. Separately, `pr-check` now emits SARIF 2.1.0 (`--sarif-out`), while the reusable job's explicit `permissions` block (`contents: read`, `pull-requests: write`) zeroes out `security-events` so an in-job `upload-sarif` step cannot succeed without forcing every caller to grant `security-events: write`.
- **Change:**
  1. Add a final `Enforce PR check gate` step (`if: ${{ (steps.install.outcome == 'failure' || steps.check.outcome == 'failure') && inputs.fail_on != 'none' }}`) that exits `1` after artifact upload and sticky-comment upsert finish. Callers using the default `fail_on: none` (including `.github/workflows/arch-pr-check.yml`) remain non-failing.
  2. Pass `--sarif-out "$RUNNER_TEMP/pr-check.sarif"` in `Run arch-indexer pr-check` and upload `pr-check.sarif` alongside `pr-check-report.v1.json` in the workflow artifact step (`arch-indexer-pr-check-pr-${{ github.event.pull_request.number }}-${{ github.sha }}`).
  3. Keep the reusable workflow's `permissions` block unchanged (`contents: read`, `pull-requests: write`) with no built-in `upload-sarif` step. Callers who want GitHub Code Scanning download the archived artifact and upload `pr-check.sarif` in their own follow-up job with `security-events: write`:

     ```yaml
     upload-sarif:
       needs: arch-pr-check
       if: ${{ always() && !cancelled() }}
       runs-on: ubuntu-latest
       permissions:
         actions: read
         contents: read
         security-events: write
       steps:
         - uses: actions/download-artifact@v4
           with:
             name: arch-indexer-pr-check-pr-${{ github.event.pull_request.number }}-${{ github.sha }}
             path: pr-check-artifacts
         - uses: github/codeql-action/upload-sarif@v3
           with:
             sarif_file: pr-check-artifacts/pr-check.sarif
             category: arch-indexer-pr-check
     ```
- **Verification:** Covered by `actionlint .github/workflows/pr-check.yml` and `tests/test_pr_check_workflow_contract.py`.
