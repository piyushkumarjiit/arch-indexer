"""Backward-compatibility shim for ``arch_indexer.core.packages``."""

import sys as _sys

from arch_indexer.core import packages as _impl

_sys.modules[__name__] = _impl
