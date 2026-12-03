"""Backward-compatibility shim for ``arch_indexer.core.parts``."""

import sys as _sys

from arch_indexer.core import parts as _impl

_sys.modules[__name__] = _impl
