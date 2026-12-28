type: fixed

Preserve and rebuild cross-file Python entrypoints (such as Django `ModelAdmin.get_urls()` registered from another file) during incremental updates by tracking `source_file` on `entrypoints` and including `.register(` files in `PythonPlugin.partial_reindex_paths`.
