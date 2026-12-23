type: changed

`docs generate` now writes its drafts to the cache directory instead of `.arch-indexer-drafts/` inside the target repository. Work packets from `plan` now include the cited files and short secret-masked source excerpts, so LLM writers cite real `file:line` spans. Draft prompts now state the exact front-matter schema and style rules and no longer let writers emit diagrams.
