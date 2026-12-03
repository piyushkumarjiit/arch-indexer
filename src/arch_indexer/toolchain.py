"""Backward-compatibility shim for ``arch_indexer.core.toolchain``."""

import sys as _sys

from arch_indexer.core import toolchain as _impl

_sys.modules[__name__] = _impl
