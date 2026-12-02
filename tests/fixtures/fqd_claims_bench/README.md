# FQD claims scorer self-tests

The verdict files in this directory are deterministic self-tests for
`scripts/score_fqd_claims_bench.py`. They are synthetic and do not represent a judge run.

M-B4 part 2 is closed only by scoring a real cross-family, repo-reading judge
`verdicts.jsonl` over the FQD c373aec claims with this scorer. The self-test fixtures only
show that the scorer accepts defect-stating rationales, rejects label-only or
span-starved notes, enforces ground-truth coverage, and reads the verdict taxonomy.
