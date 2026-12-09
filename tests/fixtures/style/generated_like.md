# User Guide

<!-- SECTION:guide-sec1:START -->
## Overview

<!-- SLICE:overview -->
The `verify_claims_gate` helper validates `docs/DESIGN.md`[^1] before assembly completes.
It wraps long lines at roughly one hundred columns so that diffs stay readable across
review passes.[^2]

> [!NOTE]
> Blockquotes and alerts must not produce prose units during style checks.

| Component | Purpose | Owner |
| :--- | :--- | :--- |
| `markdown_utils` | Shared prose parser | Core |

<!-- AUTO-DIAGRAM:START -->
```mermaid
flowchart LR
  Parser --> Gate
```
<!-- AUTO-DIAGRAM:END -->
<!-- SECTION:guide-sec1:END -->

<!-- SECTION:guide-sec3:START -->
## Tasks

### How to Deploy

Run `arch-indexer index` to build the local index before generating documentation.

1. Configure `ARCH_INDEXER_CACHE` in `.env` if you use a custom cache directory.
2. Start the local server with `arch-indexer serve --port 8080`.

Expected result: The server listens on port `8080` and serves the index.

* **Decision.** Use read-only mode when deploying to shared environments.

### Common errors and fixes

The `index.db` file is missing when the cache directory is empty. Run the indexer first.
<!-- SECTION:guide-sec3:END -->

<!-- SECTION:guide-references:START -->
## References

[^1]: `src/arch_indexer/checks/claims.py:1` — `verify_claims_gate`
[^2]: `src/arch_indexer/core/markdown_utils.py:1` — `iter_prose_units`
<!-- SECTION:guide-references:END -->
