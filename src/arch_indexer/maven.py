"""Backward-compatibility shim for ``arch_indexer.core.maven``."""

import sys as _sys

from arch_indexer.core import maven as _impl

_sys.modules[__name__] = _impl
