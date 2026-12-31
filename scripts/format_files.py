#!/usr/bin/env python3
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Format only ``.py`` file arguments with ``ruff format``."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    py_files = [path for path in args if path.endswith(".py")]
    if not py_files:
        return 0
    return subprocess.run(["ruff", "format", "--", *py_files], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
