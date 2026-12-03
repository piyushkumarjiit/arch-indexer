"""Backward-compatibility shim for ``arch_indexer.core.route_link``."""

import sys as _sys

from arch_indexer.core import route_link as _impl

_sys.modules[__name__] = _impl
