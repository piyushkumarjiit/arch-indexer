type: internal

The benchmark runner now defaults to a 600-second per-repo timeout with `--tier1` (300 otherwise) and passes `--unit-timeout-sec 60` to online index runs (120 offline).
