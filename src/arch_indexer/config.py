"""Backward-compatibility shim for ``arch_indexer.core.config``."""

import sys as _sys

from arch_indexer.core import config as _impl

_sys.modules[__name__] = _impl
