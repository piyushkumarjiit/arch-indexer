type: security

Tier 1 (SCIP) route enrichment now resolves route-path constants without risk of catastrophic regex backtracking, so crafted source lines in indexed repositories can no longer stall indexing. Source lines longer than 4096 characters are skipped when resolving such constants.
