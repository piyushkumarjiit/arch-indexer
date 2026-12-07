"""Tests for persisting ref_role in store.py and wiring ast_roles into scip.py."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from arch_indexer.core import scip_pb2
from arch_indexer.core.ast_roles import RefRole
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.store import SCHEMA_VERSION, IndexStore
from arch_indexer.plugins.scip import derive_ref_kind, ingest_scip


def _ingest_single_file(
    tmp_path: Path,
    *,
    name: str,
    rel_path: str,
    language: str,
    scip_language: str,
    source: str,
    occurrences: list[scip_pb2.Occurrence],
):
    repo = tmp_path / name
    file_path = repo / rel_path
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(source, encoding="utf-8")

    scip_index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path=rel_path,
                language=scip_language,
                occurrences=occurrences,
            )
        ]
    )
    scip_path = repo / "index.scip"
    scip_path.write_bytes(scip_index.SerializeToString())

    unit = IndexUnit(
        unit_id=f"{language}:root",
        name="root",
        language=language,
        root_dir=repo,
        files=[file_path],
    )
    return ingest_scip(scip_path, unit)


def test_store_migrates_v2_2_db_adding_ref_role_and_accepts_null(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v2_2.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO meta(key, value) VALUES ('schema_version', '2.2');
        CREATE TABLE files (
            path TEXT PRIMARY KEY,
            language TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            line_count INTEGER NOT NULL,
            module TEXT NOT NULL,
            tier TEXT NOT NULL,
            fallback_reason TEXT,
            ecosystem TEXT,
            unit_id TEXT
        );
        CREATE TABLE "references" (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            symbol_fqname TEXT NOT NULL,
            file_path TEXT NOT NULL,
            line INTEGER NOT NULL,
            col INTEGER NOT NULL,
            ref_kind TEXT NOT NULL
        );
        CREATE TABLE unresolved_refs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            line INTEGER NOT NULL,
            raw_symbol TEXT NOT NULL,
            language TEXT NOT NULL,
            ref_kind TEXT
        );
        """
    )
    conn.commit()
    conn.close()

    with IndexStore(db_path) as store:
        assert store.get_meta("schema_version") == SCHEMA_VERSION == "2.2"
        ref_cols = {
            row[1] for row in store.conn.execute('PRAGMA table_info("references")').fetchall()
        }
        unres_cols = {
            row[1] for row in store.conn.execute("PRAGMA table_info(unresolved_refs)").fetchall()
        }
        assert "ref_role" in ref_cols
        assert {"ref_kind", "ref_role"} <= unres_cols

        store.insert_references(
            [
                {
                    "symbol_fqname": "pkg.Foo",
                    "file_path": "a.py",
                    "line": 1,
                    "col": 0,
                    "ref_kind": "read",
                },
                {
                    "symbol_fqname": "pkg.Bar",
                    "file_path": "a.py",
                    "line": 2,
                    "col": 4,
                    "ref_kind": "type",
                    "ref_role": RefRole.PACKAGE_QUALIFIER.value,
                },
            ]
        )
        store.insert_unresolved_refs(
            [
                {
                    "file_path": "a.py",
                    "line": 1,
                    "raw_symbol": "ext.Foo",
                    "language": "python",
                    "ref_kind": "read",
                },
                {
                    "file_path": "a.py",
                    "line": 2,
                    "raw_symbol": "ext.Bar",
                    "language": "python",
                    "ref_kind": "type",
                    "ref_role": RefRole.TYPE_REF.value,
                },
            ]
        )

        ref_rows = [
            tuple(r)
            for r in store.conn.execute(
                'SELECT symbol_fqname, ref_kind, ref_role FROM "references" ORDER BY line'
            ).fetchall()
        ]
        assert ref_rows == [
            ("pkg.Foo", "read", None),
            ("pkg.Bar", "type", "package_qualifier"),
        ]
        unres_rows = [
            tuple(r)
            for r in store.conn.execute(
                "SELECT raw_symbol, ref_kind, ref_role FROM unresolved_refs ORDER BY line"
            ).fetchall()
        ]
        assert unres_rows == [
            ("ext.Foo", "read", None),
            ("ext.Bar", "type", "type_ref"),
        ]


def test_derive_ref_kind_respects_ast_role() -> None:
    occ = scip_pb2.Occurrence()
    for role in (
        RefRole.PACKAGE_QUALIFIER,
        RefRole.STRUCT_LITERAL,
        RefRole.TYPE_REF,
        RefRole.ANNOTATION,
        RefRole.DECORATOR,
    ):
        assert derive_ref_kind(occ, ".", ast_role=role) == "type"
    assert derive_ref_kind(occ, "#", ast_role=RefRole.IMPORT) == "import"
    assert derive_ref_kind(occ, ".", ast_role=RefRole.METHOD_CALL) == "call"
    assert derive_ref_kind(occ, "#", ast_role=RefRole.CONSTRUCTOR_CALL) == "call"
    assert derive_ref_kind(occ, ".") == "read"


def test_scip_ingest_go_package_qualifier_and_struct_literal(tmp_path: Path) -> None:
    source = (
        "package shipping\n"
        "\n"
        "import (\n"
        '    "database/sql"\n'
        '    "net/http"\n'
        ")\n"
        "\n"
        "type Store struct {\n"
        "    db *sql.DB\n"
        "}\n"
        "\n"
        "func NewClient() *http.Client {\n"
        "    return &http.Client{}\n"
        "}\n"
    )
    # Line 8 (0-based): "    db *sql.DB" -> sql at col 8..11, DB at col 12..14
    # Line 12 (0-based): "    return &http.Client{}" -> http at col 12..16, Client at col 17..23
    occurrences = [
        scip_pb2.Occurrence(
            symbol="scip-go gomod example.com/pkg 0.1.0 `database/sql`/",
            range=[8, 8, 11],
        ),
        scip_pb2.Occurrence(
            symbol="scip-go gomod example.com/pkg 0.1.0 `database/sql`/DB#",
            range=[8, 12, 14],
        ),
        scip_pb2.Occurrence(
            symbol="scip-go gomod example.com/pkg 0.1.0 `net/http`/",
            range=[12, 12, 16],
        ),
        scip_pb2.Occurrence(
            symbol="scip-go gomod example.com/pkg 0.1.0 `net/http`/Client#",
            range=[12, 17, 23],
        ),
    ]
    res = _ingest_single_file(
        tmp_path,
        name="go_repo",
        rel_path="store.go",
        language="go",
        scip_language="Go",
        source=source,
        occurrences=occurrences,
    )

    by_line_col = {(r["line"], r["col"]): r for r in res.references}
    assert by_line_col[(9, 8)]["ref_role"] == "package_qualifier"
    assert by_line_col[(9, 8)]["ref_kind"] == "type"
    assert by_line_col[(9, 12)]["ref_role"] == "type_ref"
    assert by_line_col[(9, 12)]["ref_kind"] == "type"
    assert by_line_col[(13, 12)]["ref_role"] == "package_qualifier"
    assert by_line_col[(13, 12)]["ref_kind"] == "type"
    assert by_line_col[(13, 17)]["ref_role"] == "struct_literal"
    assert by_line_col[(13, 17)]["ref_kind"] == "type"

    unres_by_sym = {u["raw_symbol"]: u for u in res.unresolved_refs}
    assert unres_by_sym["database/sql"]["ref_role"] == "package_qualifier"
    assert unres_by_sym["database/sql"]["ref_kind"] == "type"
    assert unres_by_sym["net/http"]["ref_role"] == "package_qualifier"
    assert unres_by_sym["net/http"]["ref_kind"] == "type"
    assert unres_by_sym["net/http.Client"]["ref_role"] == "struct_literal"
    assert unres_by_sym["net/http.Client"]["ref_kind"] == "type"


def test_scip_ingest_java_python_ts_ref_roles(tmp_path: Path) -> None:
    java_src = (
        "class Repo {\n    Object mk(Object ds) {\n        return new JdbcTemplate(ds);\n    }\n}\n"
    )
    java_res = _ingest_single_file(
        tmp_path,
        name="java_repo",
        rel_path="Repo.java",
        language="java",
        scip_language="Java",
        source=java_src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol=(
                    "scip-java maven org.springframework/spring-jdbc 6.0.0 "
                    "org/springframework/jdbc/core/JdbcTemplate#"
                ),
                range=[2, 19, 31],
            )
        ],
    )
    assert java_res.references[0]["ref_role"] == "constructor_call"
    assert java_res.references[0]["ref_kind"] == "call"

    py_src = "def save(session, x):\n    session.add(x)\n"
    py_res = _ingest_single_file(
        tmp_path,
        name="py_repo",
        rel_path="app.py",
        language="python",
        scip_language="Python",
        source=py_src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-python pypi sqlalchemy 2.0.0 sqlalchemy/orm/Session#add().",
                range=[1, 12, 15],
            )
        ],
    )
    assert py_res.references[0]["ref_role"] == "method_call"
    assert py_res.references[0]["ref_kind"] == "call"

    ts_src = 'import axios from "axios";\nexport function mk() { return new Service(); }\n'
    ts_res = _ingest_single_file(
        tmp_path,
        name="ts_repo",
        rel_path="client.ts",
        language="typescript",
        scip_language="TypeScript",
        source=ts_src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`service.ts`/Service#",
                range=[1, 34, 41],
            )
        ],
    )
    assert ts_res.references[0]["ref_role"] == "constructor_call"
    assert ts_res.references[0]["ref_kind"] == "call"
    ts_imports = [u for u in ts_res.unresolved_refs if u["raw_symbol"] == "axios"]
    assert len(ts_imports) == 1
    assert ts_imports[0]["ref_kind"] == "import"
    assert ts_imports[0]["ref_role"] == "import"


@pytest.mark.parametrize(
    ("rel_path", "language"),
    [
        ("Panel.tsx", "typescript"),
        ("Panel.jsx", "javascript"),
        ("Panel.js", "javascript"),
        ("Panel.js", "typescript"),
        ("Panel.mjs", "javascript"),
        ("Panel.cjs", "javascript"),
        ("Panel.TSX", "typescript"),
    ],
)
def test_scip_ingest_jsx_file_uses_tsx_grammar(
    tmp_path: Path, rel_path: str, language: str
) -> None:
    source = (
        "export function Panel({ x }) {\n"
        "  useThing(x);\n"
        "  return <Button onClick={handle}>{label}</Button>;\n"
        "}\n"
    )
    res = _ingest_single_file(
        tmp_path,
        name=f"jsx_repo_{rel_path}_{language}",
        rel_path=rel_path,
        language=language,
        scip_language="TypeScript",
        source=source,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`hooks.ts`/useThing().",
                range=[1, 2, 10],
            ),
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`ui.tsx`/Button#",
                range=[2, 10, 16],
            ),
        ],
    )
    by_line_col = {(r["line"], r["col"]): r for r in res.references}
    assert by_line_col[(2, 2)]["ref_kind"] == "call"
    assert by_line_col[(2, 2)]["ref_role"] == "method_call"
    assert by_line_col[(3, 10)]["ref_kind"] == "read"
    assert by_line_col[(3, 10)]["ref_role"] == "unknown"


def test_scip_ingest_ts_file_keeps_typescript_grammar(tmp_path: Path) -> None:
    source = "const x = <MyType>val;\nexport const y = doThing(x);\n"
    res = _ingest_single_file(
        tmp_path,
        name="ts_cast_repo",
        rel_path="cast.ts",
        language="typescript",
        scip_language="TypeScript",
        source=source,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`types.ts`/MyType#",
                range=[0, 11, 17],
            ),
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`util.ts`/doThing().",
                range=[1, 17, 24],
            ),
        ],
    )
    by_line_col = {(r["line"], r["col"]): r for r in res.references}
    assert by_line_col[(1, 11)]["ref_kind"] == "type"
    assert by_line_col[(1, 11)]["ref_role"] == "type_ref"
    assert by_line_col[(2, 17)]["ref_kind"] == "call"
    assert by_line_col[(2, 17)]["ref_role"] == "method_call"


def test_derive_ref_kind_decorator_preserves_call_signals() -> None:
    occ = scip_pb2.Occurrence()
    line = "@router.get('/x', dependencies=[Depends(get_db)])\n"
    depends_col = line.index("Depends")
    depends = scip_pb2.Occurrence(range=[0, depends_col, depends_col + len("Depends")])
    assert derive_ref_kind(occ, ").", ast_role=RefRole.DECORATOR) == "call"
    function_occ = scip_pb2.Occurrence(syntax_kind=scip_pb2.SyntaxKind.IdentifierFunction)
    assert derive_ref_kind(function_occ, ".", ast_role=RefRole.DECORATOR) == "call"
    assert derive_ref_kind(occ, ".", tier2_ref_kind="call", ast_role=RefRole.DECORATOR) == "call"
    assert derive_ref_kind(depends, "#", line_text=line, ast_role=RefRole.DECORATOR) == "call"
    assert derive_ref_kind(occ, ".", ast_role=RefRole.DECORATOR) == "type"
    assert derive_ref_kind(occ, "#", ast_role=RefRole.DECORATOR) == "type"


def test_scip_ingest_decorator_calls_keep_call_kind(tmp_path: Path) -> None:
    py_src = '@router.get("/x", dependencies=[Depends(get_db)])\ndef ep():\n    pass\n'
    py_res = _ingest_single_file(
        tmp_path,
        name="py_decorator_repo",
        rel_path="app.py",
        language="python",
        scip_language="Python",
        source=py_src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-python pypi fastapi 0.1.0 fastapi/routing.py/APIRouter.",
                range=[0, 1, 7],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi fastapi 0.1.0 fastapi/routing.py/APIRouter#get().",
                range=[0, 8, 11],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi fastapi 0.1.0 fastapi/params.py/Depends#",
                range=[0, 32, 39],
            ),
        ],
    )
    py_by_line_col = {(r["line"], r["col"]): r for r in py_res.references}
    assert py_by_line_col[(1, 1)]["ref_kind"] == "type"
    assert py_by_line_col[(1, 1)]["ref_role"] == "decorator"
    assert py_by_line_col[(1, 8)]["ref_kind"] == "call"
    assert py_by_line_col[(1, 8)]["ref_role"] == "decorator"
    assert py_by_line_col[(1, 32)]["ref_kind"] == "call"
    assert py_by_line_col[(1, 32)]["ref_role"] == "decorator"

    ts_src = "@Inject(forwardRef(() => Svc))\nclass C {}\n"
    ts_res = _ingest_single_file(
        tmp_path,
        name="ts_decorator_repo",
        rel_path="client.ts",
        language="typescript",
        scip_language="TypeScript",
        source=ts_src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`inject.ts`/Inject().",
                range=[0, 1, 7],
            ),
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`inject.ts`/forwardRef().",
                range=[0, 8, 18],
            ),
            scip_pb2.Occurrence(
                symbol="scip-typescript npm app 1.0.0 src/`svc.ts`/Service#",
                range=[0, 25, 28],
            ),
        ],
    )
    ts_by_line_col = {(r["line"], r["col"]): r for r in ts_res.references}
    assert ts_by_line_col[(1, 1)]["ref_kind"] == "call"
    assert ts_by_line_col[(1, 1)]["ref_role"] == "decorator"
    assert ts_by_line_col[(1, 8)]["ref_kind"] == "call"
    assert ts_by_line_col[(1, 8)]["ref_role"] == "decorator"
    assert ts_by_line_col[(1, 25)]["ref_kind"] == "type"
    assert ts_by_line_col[(1, 25)]["ref_role"] == "decorator"


def test_scip_python_qualified_calls_anchored_at_object(tmp_path: Path) -> None:
    """Qualified Python calls anchored at attribute.object classify by the called member."""
    src = (
        "import httpx\n"
        "import redis\n"
        "import requests\n"
        "import sqlalchemy\n"
        'req = httpx.Request("GET", "https://example.com")\n'
        "client = httpx.AsyncClient()\n"
        'pool = redis.from_url("redis://localhost:6379/0")\n'
        'col = sqlalchemy.Column("id")\n'
        "getter = requests.get\n"
        'resp = requests.get("https://example.com")\n'
    )
    res = _ingest_single_file(
        tmp_path,
        name="py_qualified_calls",
        rel_path="clients.py",
        language="python",
        scip_language="Python",
        source=src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-python pypi httpx 0.27.0 httpx/_models.py/Request#",
                range=[4, 6, 11],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi httpx 0.27.0 httpx/_client.py/AsyncClient#",
                range=[5, 9, 14],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi redis 5.0.0 redis/client.py/from_url().",
                range=[6, 7, 12],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi sqlalchemy 2.0.0 sqlalchemy/sql/schema.py/Column#",
                range=[7, 6, 16],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi requests 2.31.0 requests/__init__:",
                range=[8, 9, 17],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi requests 2.31.0 requests/__init__:",
                range=[9, 7, 15],
            ),
        ],
    )
    by_line_col = {(r["line"], r["col"]): r for r in res.references}
    assert by_line_col[(5, 6)]["ref_kind"] == "call"
    assert by_line_col[(5, 6)]["ref_role"] == RefRole.CONSTRUCTOR_CALL.value
    assert by_line_col[(6, 9)]["ref_kind"] == "call"
    assert by_line_col[(6, 9)]["ref_role"] == RefRole.CONSTRUCTOR_CALL.value
    assert by_line_col[(7, 7)]["ref_kind"] == "call"
    assert by_line_col[(7, 7)]["ref_role"] == RefRole.METHOD_CALL.value
    assert by_line_col[(8, 6)]["ref_kind"] == "call"
    assert by_line_col[(8, 6)]["ref_role"] == RefRole.CONSTRUCTOR_CALL.value
    assert by_line_col[(9, 9)]["ref_kind"] == "type"
    assert by_line_col[(9, 9)]["ref_role"] == RefRole.PACKAGE_QUALIFIER.value
    assert by_line_col[(10, 7)]["ref_kind"] != "call"
    assert by_line_col[(10, 7)]["ref_role"] == RefRole.METHOD_CALL.value


def test_scip_python_call_receiver_not_upgraded_to_call(tmp_path: Path) -> None:
    """Non-local receiver objects at attribute.object are not reclassified as calls."""
    src = (
        "from app.log import logger\n"
        "from app.svc import MyService\n"
        'logger.info("x")\n'
        "MyService.build()\n"
    )
    res = _ingest_single_file(
        tmp_path,
        name="py_call_receivers",
        rel_path="caller.py",
        language="python",
        scip_language="Python",
        source=src,
        occurrences=[
            scip_pb2.Occurrence(
                symbol="scip-python pypi app 0.1.0 app/log.py/logger.",
                range=[2, 0, 6],
            ),
            scip_pb2.Occurrence(
                symbol="scip-python pypi app 0.1.0 app/svc.py/MyService#",
                range=[3, 0, 9],
            ),
        ],
    )
    by_line_col = {(r["line"], r["col"]): r for r in res.references}
    assert by_line_col[(3, 0)]["ref_kind"] != "call"
    assert by_line_col[(3, 0)]["ref_role"] == RefRole.UNKNOWN.value
    assert by_line_col[(4, 0)]["ref_kind"] != "call"
    assert by_line_col[(4, 0)]["ref_role"] == RefRole.UNKNOWN.value

    unresolved_by_line = {u["line"]: u for u in res.unresolved_refs}
    assert unresolved_by_line[3]["ref_kind"] != "call"
    assert unresolved_by_line[3]["ref_role"] == RefRole.UNKNOWN.value
    assert unresolved_by_line[4]["ref_kind"] != "call"
    assert unresolved_by_line[4]["ref_role"] == RefRole.UNKNOWN.value


def test_scip_python_qualified_calls_real_module_anchor_symbols(tmp_path: Path) -> None:
    """Real scip-python anchors module-qualified calls at a namespace or import-alias symbol.

    Installed packages surface as ``pkg/__init__:`` at the module identifier and uninstalled
    ones as an import-bound ``local N``; both take the role of the called member while
    keeping their non-call ref_kind.
    """
    src = (
        "import httpx\n"
        "import redis\n"
        "import sqlalchemy\n"
        'req = httpx.Request("GET", "https://example.com")\n'
        "client = httpx.AsyncClient()\n"
        'pool = redis.from_url("redis://localhost:6379/0")\n'
        'col = sqlalchemy.Column("id", sqlalchemy.Integer)\n'
    )
    httpx_ns = "scip-python python httpx 0.28.1 httpx/__init__:"
    res = _ingest_single_file(
        tmp_path,
        name="py_real_module_anchors",
        rel_path="clients.py",
        language="python",
        scip_language="Python",
        source=src,
        occurrences=[
            scip_pb2.Occurrence(symbol=httpx_ns, range=[0, 7, 12]),
            scip_pb2.Occurrence(symbol="local 0", range=[1, 7, 12]),
            scip_pb2.Occurrence(symbol="local 1", range=[2, 7, 17]),
            scip_pb2.Occurrence(symbol=httpx_ns, range=[3, 6, 11]),
            scip_pb2.Occurrence(symbol=httpx_ns, range=[4, 9, 14]),
            scip_pb2.Occurrence(symbol="local 0", range=[5, 7, 12]),
            scip_pb2.Occurrence(symbol="local 1", range=[6, 6, 16]),
            scip_pb2.Occurrence(symbol="local 1", range=[6, 30, 40]),
        ],
    )
    roles = {(r["line"], r["col"]): (r["ref_kind"], r["ref_role"]) for r in res.references}
    assert roles[(4, 6)][1] == RefRole.CONSTRUCTOR_CALL.value
    assert roles[(5, 9)][1] == RefRole.CONSTRUCTOR_CALL.value
    assert roles[(6, 7)][1] == RefRole.METHOD_CALL.value
    assert roles[(7, 6)][1] == RefRole.CONSTRUCTOR_CALL.value
    assert roles[(7, 30)][1] == RefRole.PACKAGE_QUALIFIER.value
    for pos in [(4, 6), (5, 9), (6, 7), (7, 6)]:
        assert roles[pos][0] != "call"
