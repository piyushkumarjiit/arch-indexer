# Decision: Enforce PR-check workflow gate after comment upsert and add opt-in SARIF upload

- **Extends:** `docs/decisions/0002-pr-check-comment-on-gate-failure.md`.
- **Status:** Accepted.
- **Problem:** `Run arch-indexer pr-check` in `.github/workflows/pr-check.yml` uses `continue-on-error: true` so artifact upload and sticky PR comment upsert still run when `--fail-on` exits `3`. Because no subsequent step re-checked `steps.check.outcome`, callers passing `fail_on: high|medium|all` received a green GitHub Actions check even when the gate tripped. Separately, `pr-check` now emits SARIF 2.1.0 (`--sarif-out`), which workflows should archive and optionally upload to GitHub Code Scanning without breaking callers that lack `security-events: write`.
- **Change:**
  1. Add a final `Enforce PR check gate` step (`if: ${{ steps.check.outcome == 'failure' && inputs.fail_on != 'none' }}`) that exits `1` after artifact upload, optional SARIF upload, and sticky-comment upsert finish. Callers using the default `fail_on: none` (including `.github/workflows/arch-pr-check.yml`) remain non-failing.
  2. Pass `--sarif-out "$RUNNER_TEMP/pr-check.sarif"` in `Run arch-indexer pr-check` and upload `pr-check.sarif` alongside `pr-check-report.v1.json` in the workflow artifact step.
  3. Add `sarif_upload` (`boolean`, default `false`) to `workflow_call.inputs`, gating a SHA-pinned `github/codeql-action/upload-sarif` step. Callers must grant `security-events: write` only when setting `sarif_upload: true`; the reusable workflow's own `permissions` block stays `contents: read` and `pull-requests: write`.
- **Verification:** Covered by `actionlint .github/workflows/pr-check.yml` and `tests/test_pr_check_workflow_contract.py`.
