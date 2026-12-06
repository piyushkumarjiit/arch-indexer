type: added

Every `arch-indexer` command now accepts a global `--config <path>` option, placed before or after the subcommand, that loads `.arch-indexer.toml` settings from another file instead of the repository root. The `ARCH_INDEXER_CONFIG` environment variable does the same when `--config` is not passed, and a path that does not exist or is not a file fails the command with exit code 1.
