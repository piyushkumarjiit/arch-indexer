type: internal

Moved Markdown sentence splitting (`_split_markdown_sentences`) and inline-span masking out of `checks/claims.py` into `core/markdown_utils.py`, and added the shared `ProseUnit` / `iter_prose_units` parser and word-counting helpers for prose checks.
