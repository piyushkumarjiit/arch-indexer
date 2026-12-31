type: internal

Configured `commands.format_files` in `.no-mistakes.yaml` with `scripts/format_files.py` so fix rounds format touched Python files while ignoring non-Python paths, and aligned `Makefile`'s `lint` target with `.factory/gates.yaml` (`ruff check . && ruff format --check .`).
