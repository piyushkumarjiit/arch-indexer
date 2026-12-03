"""Backward-compatibility shim for ``arch_indexer.core.graph_rules``."""

import sys as _sys

from arch_indexer.core import graph_rules as _impl

_sys.modules[__name__] = _impl
