"""Backward-compatibility shim for ``arch_indexer.core.bundle``."""

import sys as _sys

from arch_indexer.core import bundle as _impl

_sys.modules[__name__] = _impl
