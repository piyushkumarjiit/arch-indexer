type: internal

Pytest now keeps `tmp_path` directories only for failed tests (`tmp_path_retention_policy = "failed"`), so passing test runs no longer leave gigabytes of scratch under `/tmp/pytest-of-<user>/`.
