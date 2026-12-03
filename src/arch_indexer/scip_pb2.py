"""Backward-compatibility shim for ``arch_indexer.core.scip_pb2``."""

import sys as _sys

from arch_indexer.core import scip_pb2 as _impl

_sys.modules[__name__] = _impl
