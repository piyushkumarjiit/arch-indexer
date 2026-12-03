"""Backward-compatibility shim for ``arch_indexer.core.rule_engine``."""

import sys as _sys

from arch_indexer.core import rule_engine as _impl

_sys.modules[__name__] = _impl
