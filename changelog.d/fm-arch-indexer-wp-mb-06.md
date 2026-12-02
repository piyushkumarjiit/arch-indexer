type: changed

`verify-claims plan` now also raises a claim for each uncited technical sentence, list item, or table row in non-exempt document sections, keeps wrapped Markdown sentences intact, and flags claim text cut at 2,000 characters. `verify-claims gate` now requires the writer and every judge to come from different model families, refuses a model name it cannot recognize unless `--writer-family`/`--judge-family` declares that family, uses a strict-majority quorum, and records a `disputed` verdict when judges flag a claim without a majority bucket.
