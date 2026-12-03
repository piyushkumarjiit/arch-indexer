"""Backward-compatibility shim for ``arch_indexer.core.mermaid_gen``."""

import sys as _sys

from arch_indexer.core import mermaid_gen as _impl

_sys.modules[__name__] = _impl
