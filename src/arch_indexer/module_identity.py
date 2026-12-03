"""Backward-compatibility shim for ``arch_indexer.core.module_identity``."""

import sys as _sys

from arch_indexer.core import module_identity as _impl

_sys.modules[__name__] = _impl
