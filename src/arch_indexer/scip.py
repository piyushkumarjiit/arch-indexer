"""Backward-compatibility shim for ``arch_indexer.plugins.scip``."""

import sys as _sys

from arch_indexer.plugins import scip as _impl

_sys.modules[__name__] = _impl
