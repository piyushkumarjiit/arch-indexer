type: internal

The benchmark scorer now strips `:*` wildcards from canonical names, adds an `http_routes_method_path_only` category with per-repo `handler_accuracy`, reports `diagnosed_miss` beside `silent_miss`, writes micro/macro `totals` to run results, and accepts the `holdout_v3a_rust` and `holdout_v3c` tracks.
