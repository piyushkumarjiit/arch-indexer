# SPDX-License-Identifier: FSL-1.1-ALv2
"""Regression tests for _Exit raised by refuse() inside except _Exit blocks."""

from __future__ import annotations

from collections import ChainMap
from pathlib import Path

import tree_sitter_python as tspython
from tree_sitter import Language, Parser

from arch_indexer.core.auth_resolver import (
    FrameworkSemantics,
    PythonReader,
    ResolvedTarget,
    _ResolveContext,
)
from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.plugins.typescript_plugin import TypeScriptPlugin


def test_express_unread_root_throw_does_not_crash_project(tmp_path: Path) -> None:
    """An Express guard reading an unread root and throwing becomes not_determined."""
    (tmp_path / "auth.ts").write_text(
        "export function unreadThrow(req: any, res: any, next: any) {\n"
        "  if (!req.cookies) {\n"
        '    throw new Error("401 Unauthorized");\n'
        "  }\n"
        "  next();\n"
        "}\n"
        "export function requireUser(req: any, res: any, next: any) {\n"
        "  if (!req.user) {\n"
        "    return res.status(401).json({ error: 'unauthorized' });\n"
        "  }\n"
        "  next();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.ts").write_text(
        "import express from 'express';\n"
        "import { unreadThrow, requireUser } from './auth';\n"
        "const app = express();\n"
        "const handler = (req: any, res: any) => res.json({ ok: true });\n"
        "app.get('/unread', unreadThrow, handler);\n"
        "app.get('/guarded', requireUser, handler);\n",
        encoding="utf-8",
    )
    files = sorted(tmp_path.rglob("*.ts"))
    unit = IndexUnit(
        unit_id="ts:unread-refusal",
        name="express",
        language="typescript",
        root_dir=tmp_path,
        files=files,
    )
    res = TypeScriptPlugin().index_unit_tier2(unit, {})
    by_route = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert by_route["/unread"]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert by_route["/guarded"]["auth_status"] == AUTH_STATUS_PROTECTED


def test_python_reader_method_unread_throw_returns_unresolved() -> None:
    """PythonReader.method() returns 'unresolved' when refuse() raises inside except _Exit."""
    src = (
        "class MyView:\n"
        "    def dispatch(self, request):\n"
        "        if not request.session:\n"
        "            raise PermissionDenied()\n"
        "        return super().dispatch(request)\n"
    )
    tree = Parser(Language(tspython.language())).parse(src.encode("utf-8"))
    cls_node = tree.root_node.children[0]
    body = cls_node.child_by_field_name("body")
    assert body is not None
    method_node = next(c for c in body.children if c.type == "function_definition")

    reader = PythonReader()
    reader.ctx = _ResolveContext(lambda _n, _f: None, FrameworkSemantics(), None)
    reader.fp = "views.py"
    reader.decls = {}
    reader.results = {}
    reader.made = {}
    reader.reads_identity = False
    reader.opaque = set()
    reader.plan = [False]
    reader.env = ChainMap({})
    reader.fn_scope = reader.env.maps[0]
    reader.stack = []
    reader.pos = 0
    reader.in_try = 0
    reader.code = None
    reader.sent = None
    reader.seen = set()
    reader.cmp_prefixes = []
    reader.trees = {}

    target = ResolvedTarget(
        kind="method",
        file_path="views.py",
        symbol="MyView.dispatch",
        options={"node": method_node, "keeps": False},
    )
    assert reader.method(target) == "unresolved"
