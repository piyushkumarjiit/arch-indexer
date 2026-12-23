type: added

The new `verify-claims calibrate` command scores a judge model's verdicts against a seeded ground-truth suite and reports its precision, recall and exact accuracy at flagging contradicted, partial and bad-citation claims. It exits `3` when precision or recall falls below `--min-precision` or `--min-recall` (default `0.90` each).
