# Decision: Post the PR check comment even when `fail_on` trips

- **Deviation from:** AI PR check spec v2, section 4.2 (reusable `pr-check.yml`), which gated the "Upsert sticky PR comment" step on `steps.check.outcome == 'success'`.
- **Status:** Accepted.
- **Problem:** `arch-indexer pr-check` writes the Markdown comment and then exits 3 when a non-`none` `fail_on` gate trips. Because the check step runs with `continue-on-error: true`, its outcome becomes `failure`, so the spec's condition skipped the comment. PRs with real gating findings got no comment and any earlier sticky comment kept showing stale results.
- **Change:** The upsert step now runs on `!cancelled() && steps.check.outcome != 'skipped'`. The script already skips when no Markdown file was generated, so a crashed check still posts nothing.
- **Unchanged:** The check step keeps `continue-on-error: true`; the job's pass/fail behaviour is the same as the spec.
- **Verification:** The repo has no workflow execution harness, so this is covered by `actionlint` and by `test_cli_gate_tripped_still_writes_comment_markdown`, which shows the Markdown file is written before the gate exit code is returned.
