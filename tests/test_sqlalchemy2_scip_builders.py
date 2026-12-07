# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for SQLAlchemy 2.0 lowercase builder exclusions and Sequence.create DDL edges."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.core import scip_pb2
from arch_indexer.core.plugin_types import IndexUnit
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.graph_rules import classify_token_rule
from arch_indexer.indexer import run_index
from arch_indexer.scip import ingest_scip

_LOWERCASE_ORM_BUILDERS = (
    "sqlalchemy.orm.mapped_column",
    "sqlalchemy.orm.relationship",
    "sqlalchemy.orm.backref",
    "sqlalchemy.orm.column_property",
    "sqlalchemy.orm.deferred",
    "sqlalchemy.orm.composite",
    "sqlalchemy.orm.synonym",
    "sqlalchemy.orm.declared_attr",
    "sqlalchemy.orm.declarative_base",
    "sqlalchemy.orm.foreign",
    "sqlalchemy.orm.remote",
    "sqlalchemy.orm.validates",
    "sqlalchemy.orm.reconstructor",
    "sqlalchemy.orm.orm_insert_sentinel",
)

_LOWERCASE_EXT_BUILDERS = (
    "sqlalchemy.ext.associationproxy.association_proxy",
    "sqlalchemy.ext.hybrid.hybrid_property",
    "sqlalchemy.ext.hybrid.hybrid_method",
)

_SCIP_INTERNAL_LOWERCASE_BUILDERS = (
    "sqlalchemy.orm._orm_constructors.py.mapped_column",
    "sqlalchemy.orm._orm_constructors.py.relationship",
    "sqlalchemy.orm._orm_constructors.py.backref",
    "sqlalchemy.orm._orm_constructors.py.column_property",
    "sqlalchemy.orm._orm_constructors.py.deferred",
    "sqlalchemy.orm._orm_constructors.py.composite",
    "sqlalchemy.orm._orm_constructors.py.synonym",
    "sqlalchemy.orm._orm_constructors.py.orm_insert_sentinel",
    "sqlalchemy.orm.decl_api.py.declared_attr",
    "sqlalchemy.orm.decl_api.py.declarative_base",
    "sqlalchemy.orm.relationships.py.foreign",
    "sqlalchemy.orm.relationships.py.remote",
    "sqlalchemy.orm.mapper.py.validates",
    "sqlalchemy.orm.mapper.py.reconstructor",
    "sqlalchemy.ext.associationproxy.py.association_proxy",
    "sqlalchemy.ext.hybrid.py.hybrid_property",
    "sqlalchemy.ext.hybrid.py.hybrid_method",
)


@pytest.mark.parametrize(
    "token",
    [*_LOWERCASE_ORM_BUILDERS, *_LOWERCASE_EXT_BUILDERS, *_SCIP_INTERNAL_LOWERCASE_BUILDERS],
)
def test_lowercase_sqla2_builders_are_excluded(token: str) -> None:
    assert classify_token_rule(token, ecosystem="pypi") is None


@pytest.mark.parametrize(
    "token",
    [
        "sqlalchemy.Sequence.create",
        "sqlalchemy.sql.schema.Sequence.create",
        "sqlalchemy.orm.Session.execute",
        "sqlalchemy.select",
        "sqlalchemy.text",
    ],
)
def test_sqla_query_and_ddl_tokens_still_match(token: str) -> None:
    match = classify_token_rule(token, ecosystem="pypi")
    assert match is not None
    assert match[2] == "sqlalchemy"


def test_scip_sqlalchemy2_declarative_base_and_queries(tmp_path: Path) -> None:
    """Tier-1 SCIP: DeclarativeBase lowercase builders emit no ds:sqlalchemy edge."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    models_py = repo / "app" / "models.py"
    source = (
        "from sqlalchemy import Sequence, select, text\n"
        "from sqlalchemy.ext.associationproxy import association_proxy\n"
        "from sqlalchemy.ext.hybrid import hybrid_method, hybrid_property\n"
        "from sqlalchemy.orm import (\n"
        "    DeclarativeBase, Mapped, Session, column_property, composite,\n"
        "    declarative_base, declared_attr, deferred, foreign, mapped_column,\n"
        "    orm_insert_sentinel, reconstructor, relationship, remote, synonym, validates,\n"
        ")\n"
        "\n"
        "LegacyBase = declarative_base()\n"
        "\n"
        "class Base(DeclarativeBase):\n"
        "    pass\n"
        "\n"
        "class User(Base):\n"
        "    id: Mapped[int] = mapped_column(primary_key=True)\n"
        "    bio: Mapped[str] = deferred(mapped_column())\n"
        "    full_name = column_property('a')\n"
        "    addr = composite(object, id)\n"
        "    alias = synonym('full_name')\n"
        "    orders = relationship('Order', primaryjoin=lambda: foreign(id) == remote(id))\n"
        "    order_ids = association_proxy('orders', 'id')\n"
        "    _sentinel = orm_insert_sentinel()\n"
        "    @declared_attr\n"
        "    def __tablename__(cls):\n"
        "        return 'users'\n"
        "    @validates('bio')\n"
        "    def validate_bio(self, k, v):\n"
        "        return v\n"
        "    @reconstructor\n"
        "    def init_on_load(self):\n"
        "        pass\n"
        "    @hybrid_property\n"
        "    def label(self):\n"
        "        return self.full_name\n"
        "    @hybrid_method\n"
        "    def has_label(self, other):\n"
        "        return self.full_name == other\n"
        "\n"
        "def fetch_user(session: Session):\n"
        "    session.execute(select(User))\n"
        "    session.execute(text('SELECT 1'))\n"
        "\n"
        "def init_seq(bind):\n"
        "    Sequence.create(bind)\n"
    )
    models_py.write_text(source, encoding="utf-8")
    lines = source.splitlines()

    def _span(line_idx: int, needle: str) -> list[int]:
        col = lines[line_idx].index(needle)
        return [line_idx, col, col + len(needle)]

    mod = "scip-python pypi app 0.1.0 app/models.py/"
    sqla = "scip-python pypi sqlalchemy 2.0.0 sqlalchemy/"
    occurrences = [
        # Definitions
        scip_pb2.Occurrence(
            symbol=f"{mod}Base#",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(11, "Base"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}User#",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(14, "User"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}User#__tablename__().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(24, "__tablename__"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}User#validate_bio().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(27, "validate_bio"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}User#init_on_load().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(30, "init_on_load"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}User#label().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(33, "label"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}User#has_label().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(36, "has_label"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}fetch_user().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(39, "fetch_user"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{mod}init_seq().",
            symbol_roles=scip_pb2.SymbolRole.Definition,
            range=_span(43, "init_seq"),
        ),
        # Lowercase SQLAlchemy 2.0 builder references (should emit zero ds:sqlalchemy edges)
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/decl_api.py/declarative_base().",
            range=_span(9, "declarative_base"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/decl_api.py/DeclarativeBase#",
            range=_span(11, "DeclarativeBase"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/base.py/Mapped#",
            range=_span(15, "Mapped"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/mapped_column().",
            range=_span(15, "mapped_column"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/deferred().",
            range=_span(16, "deferred"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/column_property().",
            range=_span(17, "column_property"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/composite().",
            range=_span(18, "composite"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/synonym().",
            range=_span(19, "synonym"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/relationship().",
            range=_span(20, "relationship"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/relationships.py/foreign().",
            range=_span(20, "foreign"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/relationships.py/remote().",
            range=_span(20, "remote"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}ext/associationproxy.py/association_proxy().",
            range=_span(21, "association_proxy"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/_orm_constructors.py/orm_insert_sentinel().",
            range=_span(22, "orm_insert_sentinel"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/decl_api.py/declared_attr().",
            range=_span(23, "declared_attr"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/mapper.py/validates().",
            range=_span(26, "validates"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/mapper.py/reconstructor().",
            range=_span(29, "reconstructor"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}ext/hybrid.py/hybrid_property().",
            range=_span(32, "hybrid_property"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}ext/hybrid.py/hybrid_method().",
            range=_span(35, "hybrid_method"),
        ),
        # Real query and DDL references (must emit ds:sqlalchemy edges)
        scip_pb2.Occurrence(
            symbol=f"{sqla}orm/session.py/Session#execute().",
            range=_span(40, "execute"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}sql/selectable.py/select().",
            range=_span(40, "select"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}sql/expression.py/text().",
            range=_span(41, "text"),
        ),
        scip_pb2.Occurrence(
            symbol=f"{sqla}sql/schema.py/Sequence#create().",
            range=_span(44, "create"),
        ),
    ]

    scip_index = scip_pb2.Index(
        documents=[
            scip_pb2.Document(
                relative_path="app/models.py",
                language="Python",
                occurrences=occurrences,
            )
        ]
    )
    scip_path = tmp_path / "index.scip"
    scip_path.write_bytes(scip_index.SerializeToString())

    unit = IndexUnit(
        unit_id="python:root",
        name="root",
        language="python",
        root_dir=repo,
        files=[models_py],
    )
    result = ingest_scip(scip_path, unit)

    with IndexStore(tmp_path / "index.db") as store:
        store.insert_unit_data(
            files=result.files,
            symbols=result.symbols,
            references=result.references,
            unresolved_refs=result.unresolved_refs,
        )
        graph = build_graph(store, repo)

    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlalchemy"]
    assert {(e["source"], e["kind"], e["line"]) for e in ds_edges} == {
        ("sym:app.models.py.fetch_user", "reads", 41),
        ("sym:app.models.py.init_seq", "writes", 45),
    }
    ds_node = next(n for n in graph["data_stores"] if n["id"] == "ds:sqlalchemy")
    builder_only_lines = {10, 17, 18, 19, 20, 21, 22, 23, 24, 27, 30, 33, 36}
    assert not any(f"app/models.py:{ln}" in ds_node["evidence"] for ln in builder_only_lines)


def test_tier2_python_sqlalchemy2_declarative_base_and_queries(tmp_path: Path) -> None:
    """Tier-2 Python: DeclarativeBase lowercase builders emit no ds:sqlalchemy edge."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "models.py").write_text(
        "import sqlalchemy\n"
        "import sqlalchemy.ext.associationproxy\n"
        "import sqlalchemy.ext.hybrid\n"
        "import sqlalchemy.orm\n"
        "\n"
        "LegacyBase = sqlalchemy.orm.declarative_base()\n"
        "\n"
        "class Base(sqlalchemy.orm.DeclarativeBase):\n"
        "    pass\n"
        "\n"
        "class User(Base):\n"
        "    id: sqlalchemy.orm.Mapped[int] = sqlalchemy.orm.mapped_column(primary_key=True)\n"
        "    bio: sqlalchemy.orm.Mapped[str] = sqlalchemy.orm.deferred(\n"
        "        sqlalchemy.orm.mapped_column()\n"
        "    )\n"
        "    full_name = sqlalchemy.orm.column_property('a')\n"
        "    addr = sqlalchemy.orm.composite(object, id)\n"
        "    alias = sqlalchemy.orm.synonym('full_name')\n"
        "    orders = sqlalchemy.orm.relationship(\n"
        "        'Order',\n"
        "        primaryjoin=lambda: sqlalchemy.orm.foreign(id) == sqlalchemy.orm.remote(id),\n"
        "    )\n"
        "    order_ids = sqlalchemy.ext.associationproxy.association_proxy('orders', 'id')\n"
        "    _sentinel = sqlalchemy.orm.orm_insert_sentinel()\n"
        "\n"
        "    @sqlalchemy.orm.declared_attr\n"
        "    def __tablename__(cls):\n"
        "        return 'users'\n"
        "\n"
        "    @sqlalchemy.orm.validates('bio')\n"
        "    def validate_bio(self, key, val):\n"
        "        return val\n"
        "\n"
        "    @sqlalchemy.orm.reconstructor\n"
        "    def init_on_load(self):\n"
        "        pass\n"
        "\n"
        "    @sqlalchemy.ext.hybrid.hybrid_property\n"
        "    def label(self):\n"
        "        return self.full_name\n"
        "\n"
        "    @sqlalchemy.ext.hybrid.hybrid_method\n"
        "    def has_label(self, other):\n"
        "        return self.full_name == other\n"
        "\n"
        "def fetch_user(session):\n"
        "    session.execute(sqlalchemy.select(User))\n"
        "    session.execute(sqlalchemy.text('SELECT 1'))\n"
        "\n"
        "def init_seq(bind):\n"
        "    sqlalchemy.Sequence.create(bind)\n",
        encoding="utf-8",
    )

    cache_dir = tmp_path / "cache"
    docs_dir = tmp_path / "docs"
    run_index(
        repo,
        cache_dir=str(cache_dir),
        docs_dir=str(docs_dir),
        offline=True,
        force_full=True,
    )
    graph = json.loads((docs_dir / "graph.json").read_text(encoding="utf-8"))
    ds_edges = [e for e in graph["edges"] if e["target"] == "ds:sqlalchemy"]
    assert {(e["source"], e["kind"]) for e in ds_edges} == {
        ("sym:app.models.fetch_user", "reads"),
        ("sym:app.models.init_seq", "writes"),
    }
    ds_node = next(n for n in graph["data_stores"] if n["id"] == "ds:sqlalchemy")
    builder_only_lines = {6, 14, 16, 17, 18, 19, 21, 23, 24, 26, 30, 34, 38, 42}
    assert not any(f"app/models.py:{ln}" in ds_node["evidence"] for ln in builder_only_lines)
