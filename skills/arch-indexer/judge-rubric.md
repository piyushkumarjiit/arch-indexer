# M3(a) Repo-Reading Judge Rubric

This rubric governs orchestrator-dispatched M3(a) claim-verification judge workers in Step 3d of [SKILL.md](SKILL.md). `verify-claims plan` and `verify-claims gate` are strictly 0-LLM; these workers do the semantic judging in read-only mode using `claims-plan.json`, repo reads, `rg`, and `arch-indexer query`. The opt-in `docs generate --verify-claims` HTTP judge is a separate mode that judges each packet without repo-reading tools (see `docs/SPEC.md` §8.5).

## 1. Non-Negotiable Rules

1. **Cross-family independence**: The judge model must belong to a different model family than `writer_model` (`anthropic`, `openai`, `google`, `deepseek`, etc.). Never judge a document written by the same model family.
2. **Never judge from `span_text` alone**: `claims-plan.json` provides an 80-line primary `span_text` and `context_hints` as a starting point, not as the complete evidence boundary.
3. **Anti-starvation rule**: You may **never** emit `partial` (or "not shown in span") simply because a detail lies outside `span_text`. Before emitting `partial`, you **must**:
   - Read the full cited file around the cited symbol/line.
   - Follow callers/callees via `arch-indexer query <repo> def|refs|reach|flow-trace|file-symbols|entrypoints`.
   - Search the repository with `rg` for contradictory or missing implementations.
4. **Doc-citation rule (`citation_is_doc=true`)**: When a claim cites a documentation file (e.g., `README.md:231`) rather than source or config, **never** trust the cited prose. Resolve the underlying code/config implementation with `arch-indexer query` / `rg` and judge the claim against the actual code.
5. **Uncited technical claims (`source_type="uncited"`)**: Verify uncited technical claims (e.g., `DESIGN#L659`) with the exact same codebase checks as footnoted claims.

## 2. Verdict Taxonomy

Emit exactly one of these five values in `verdict`:

- **`supported`**: Every material technical assertion in `claim` is confirmed by the cited code (and underlying implementation when `citation_is_doc=true`), with no repo-wide contradiction.
- **`partial`**: Part of `claim` is accurate, **and** after checking callers/callees and `rg`, you found a specific omission, over-broad generalization, or mixed true/false sub-claim. Do **not** use `partial` as an "I didn't look outside the 80-line span" fallback.
- **`contradicted`**: The codebase directly contradicts a material assertion in `claim` (e.g., wrong HTTP method `PUT` vs `DELETE`, wrong permission scope, wrong function behavior, or fabricated capability/client).
- **`bad-citation`**: The claim text itself may be true or partially true, but `cited` points to the wrong file, wrong line, or wrong symbol (e.g., citing an unrelated helper instead of the port definition). Do not conflate `bad-citation` with `contradicted` when the underlying claim is factually false.
- **`unprovable`**: Reserved strictly for claims about external/runtime-only artifacts that cannot be verified statically from the repository.

## 3. Verification Workflow Per Claim Batch

For each claim packet `{key, source_type, doc, claim, cited, symbol, span_file, span_start_line, span_end_line, span_text, citation_is_doc, context_hints}`:

1. Read `claim` carefully and list every concrete technical assertion (endpoints, HTTP methods, auth/permission rules, config keys, counts, file paths, call flows).
2. Inspect `span_text` and `context_hints`.
3. If `citation_is_doc` is `true`, locate the underlying implementation in source/config via `rg` or `arch-indexer query` before evaluating truth.
4. For every assertion not directly proven inside `span_text`, inspect the cited file and run:
   - `arch-indexer query <repo> def <symbol>`
   - `arch-indexer query <repo> refs <symbol>`
   - `arch-indexer query <repo> reach <symbol>`
   - `arch-indexer query <repo> flow-trace <entrypoint-id>`
   - `arch-indexer query <repo> file-symbols <path>`
   - `rg -n "<pattern>" <repo>`
5. If a cited location is wrong for a true claim, emit `bad-citation` and record the correct `file:line` in `evidence` and `note`.
6. If any material assertion is false or contradicted elsewhere in the repo, emit `contradicted` (or `partial` if only a secondary qualifier is wrong/missing) and cite the exact contradicting `file:line` in `evidence` and `note`.

## 4. Required JSONL Output Format

Write one JSON object per line to `verdicts.jsonl` with **all five fields**:

```json
{
  "key": "GUIDE#4",
  "verdict": "contradicted",
  "judge_model": "gemini-4-hydrogen",
  "evidence": "server/src/auth.ts:94; server/src/app.ts:304-318,846",
  "note": "API_TOKEN authorizes all /api/* routes (not just GET /api/quota) and skips CSRF checks (app.ts:846); README.md:231 prose is inaccurate."
}
```

Field requirements:
- `key`: Exact `key` from `claims-plan.json`.
- `verdict`: One of `supported`, `partial`, `contradicted`, `bad-citation`, `unprovable`.
- `judge_model`: Explicit model identifier on every row (never rely on filename).
- `evidence`: Specific `file:line` (and optional short symbol/snippet) inspected to reach the verdict.
- `note`: Empty string `""` (or brief confirmation) for `supported`; for **every** non-`supported` verdict, must name the specific factual defect or citation mismatch and the relevant `file:line`.

## 5. Worked Examples

- **Contradicted function behavior (`DESIGN#148`)**: Claim says `applyDualBarrier` performs a read-before/read-after barrier. Inspecting `cpaWatermarkService.ts` shows `applyDualBarrier` performs zero reads and only writes `weight = 0` and `disabled = true`. Verdict: `contradicted`; `note` cites `cpaWatermarkService.ts` and explains no reads occur.
- **Contradicted HTTP method (`DESIGN#215`)**: Claim says `PUT /api/alerts` clears alerts. Inspecting `app.ts:817` and `web/src/api.ts:70` shows `DELETE /api/alerts`. Verdict: `contradicted`; `note` cites `app.ts:817` (`DELETE`, not `PUT`).
- **Doc-citation trap (`GUIDE#4`, `citation_is_doc=true`)**: Claim cites `README.md:231` saying `API_TOKEN` can only read `GET /api/quota`. Following `auth.ts:94` and `app.ts:304-318` proves `API_TOKEN` authorizes all `/api/*` routes. Verdict: `contradicted`.
- **Bad citation (`GUIDE#1`)**: Claim states port `1455` / `8795` accurately, but `cited` points to `server/src/index.ts:27` (`installServerNetworking()`) instead of `server/src/index.ts:64` (`PORT`). Verdict: `bad-citation`.
- **Uncited claim (`DESIGN#L659`)**: Uncited claim asserts configuration is environment-only and lists all variables. Repo search reveals SQLite `settings` table, YAML policy files, and omitted env vars (`HOST`, `POLL_INTERVAL_MIN`, `ALLOW_WEAK_SECRETS`, `CPA_SYNC_INTERVAL_SEC`). Verdict: `contradicted`.
