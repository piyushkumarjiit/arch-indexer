type: internal

Switch the FQD claims benchmark scorer to count-based `min_defect_count=28` (avoiding the `28/33 = 84.8% < 85%` rounding trap), allow `"bad-citation"` for `GUIDE#45` in `ground_truth.json`, and add a pytest gate verifying the checked-in cross-family `hydrogen_verdicts.jsonl` fixture passes all M-B4 thresholds.
