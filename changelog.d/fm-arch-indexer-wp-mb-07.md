type: added

Judge workers dispatched by the Firstmate skill now follow a repo-reading rubric that forbids "not shown in span" verdicts without reading the cited code and requires every non-supported note to name the specific defect and its `file:line`. `scripts/score_fqd_claims_bench.py` scores a judge `verdicts.jsonl` against the labelled FQD c373aec claims and applies the M-B4 part 2 accuracy bar.
