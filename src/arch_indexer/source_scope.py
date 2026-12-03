"""Backward-compatibility shim for ``arch_indexer.core.source_scope``."""

import sys as _sys

from arch_indexer.core import source_scope as _impl

_sys.modules[__name__] = _impl
