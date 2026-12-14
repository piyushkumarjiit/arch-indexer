type: fixed

Allow `--writer-family` / `--judge-family` overrides to supersede vendor-only model family matches (e.g. `openai/acme-local-judge`) and resolve `distill` model identifiers (e.g. `DeepSeek-R1-Distill-Llama-70B`) to their leading source-model family. For verdict rows, `--judge-family` replaces a vendor-only family only for the judge named by `--judge-model` (or the sole judge), and the gate refuses an override without `--judge-model` when several judges vote and one has a vendor-only name.
