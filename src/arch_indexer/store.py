"""Backward-compatibility shim for ``arch_indexer.core.store``."""

import sys as _sys

from arch_indexer.core import store as _impl

_sys.modules[__name__] = _impl
