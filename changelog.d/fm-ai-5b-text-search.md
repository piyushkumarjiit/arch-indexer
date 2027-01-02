type: added

New `arch-indexer query search` command and `search_code` MCP tool find code by keyword across symbol names, docstrings, comments, and file names, ranked with BM25 and cited as `file:line`. It runs locally on index.db with no network or AI calls. An existing index is rebuilt in full on the next `arch-indexer index` run to add the search data.
