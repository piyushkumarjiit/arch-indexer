"""Behavioral tests for arch_indexer.core.ast_roles."""

from __future__ import annotations

from arch_indexer.core.ast_roles import (
    RefRole,
    classify_ast_roles,
    classify_python_call_qualifiers,
    ref_role_to_legacy_kind,
)
from arch_indexer.facts.columns import LineColumns


def _pos(source: str, needle: str, occurrence: int = 0) -> tuple[int, int]:
    idx = -1
    for _ in range(occurrence + 1):
        idx = source.index(needle, idx + 1)
    return (source.count("\n", 0, idx) + 1, idx - (source.rfind("\n", 0, idx) + 1))


def _assert_roles(src: str, lang: str, cases: list[tuple[tuple[int, int], RefRole]]) -> None:
    roles = classify_ast_roles(src, lang, [p for p, _ in cases])
    for pos, expected in cases:
        assert roles[pos] == expected, f"{lang}@{pos}: got {roles[pos]}, want {expected}"


def test_legacy_kind_mapping() -> None:
    assert ref_role_to_legacy_kind(RefRole.METHOD_CALL) == "call"
    assert ref_role_to_legacy_kind(RefRole.CONSTRUCTOR_CALL) == "call"
    assert ref_role_to_legacy_kind(RefRole.IMPORT) == "import"
    assert ref_role_to_legacy_kind(RefRole.WRITE) == "write"
    for r in (
        RefRole.TYPE_REF,
        RefRole.ANNOTATION,
        RefRole.PACKAGE_QUALIFIER,
        RefRole.STRUCT_LITERAL,
        RefRole.DECORATOR,
    ):
        assert ref_role_to_legacy_kind(r) == "type"
    assert ref_role_to_legacy_kind(RefRole.FIELD_READ) == "read"
    assert ref_role_to_legacy_kind(RefRole.UNKNOWN) == "read"
    assert ref_role_to_legacy_kind(RefRole.UNKNOWN, fallback="other") == "other"


def test_go_ast_roles() -> None:
    src = (
        'package main\nimport (\n  "database/sql"\n  "net/http"\n)\n'
        "type Svc struct { db *sql.DB }\nfunc (s *Svc) Run() {\n"
        "  c := &http.Client{}\n  m := http.MethodPost\n"
        '  _ = http.NewRequestWithContext(nil, m, "", nil)\n'
        '  s.db.ExecContext(nil, c)\n  m = "GET"\n}\n'
    )
    _assert_roles(
        src,
        "go",
        [
            (_pos(src, '"net/http"'), RefRole.IMPORT),
            (_pos(src, "sql", 1), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "DB"), RefRole.TYPE_REF),
            (_pos(src, "http", 1), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "Client"), RefRole.STRUCT_LITERAL),
            (_pos(src, "http", 2), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "MethodPost"), RefRole.FIELD_READ),
            (_pos(src, "http", 3), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "NewRequestWithContext"), RefRole.METHOD_CALL),
            (_pos(src, "db", 1), RefRole.FIELD_READ),
            (_pos(src, "ExecContext"), RefRole.METHOD_CALL),
            (_pos(src, "m ="), RefRole.WRITE),
        ],
    )


def test_go_versioned_import_paths() -> None:
    src = (
        'package main\nimport (\n  "github.com/jackc/pgx/v5"\n  "gopkg.in/yaml.v3"\n)\n'
        "func f() {\n  _ = pgx.Connect(1)\n  _ = yaml.Unmarshal(1)\n}\n"
    )
    _assert_roles(
        src,
        "go",
        [
            (_pos(src, "pgx.Connect"), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "Connect"), RefRole.METHOD_CALL),
            (_pos(src, "yaml.Unmarshal"), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "Unmarshal"), RefRole.METHOD_CALL),
        ],
    )


def test_java_ast_roles() -> None:
    src = (
        "import java.net.http.HttpClient;\n"
        "class Svc extends BaseSvc implements Runner {\n"
        '  @Column(name = "x")\n  private HttpClient client;\n'
        "  Result f(Foo x) {\n    var t = new JdbcTemplate();\n"
        "    var l = new ArrayList<Foo>();\n    client.send(x);\n"
        "    var fn = HttpClient::send;\n    return (Result) x;\n  }\n}\n"
    )
    _assert_roles(
        src,
        "java",
        [
            (_pos(src, "HttpClient", 0), RefRole.IMPORT),
            (_pos(src, "BaseSvc"), RefRole.TYPE_REF),
            (_pos(src, "Runner"), RefRole.TYPE_REF),
            (_pos(src, "Column"), RefRole.ANNOTATION),
            (_pos(src, "HttpClient", 1), RefRole.TYPE_REF),
            (_pos(src, "Result", 0), RefRole.TYPE_REF),
            (_pos(src, "Foo", 0), RefRole.TYPE_REF),
            (_pos(src, "JdbcTemplate"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "ArrayList"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "Foo", 1), RefRole.TYPE_REF),
            (_pos(src, "send", 0), RefRole.METHOD_CALL),
            (_pos(src, "send", 1), RefRole.METHOD_CALL),
            (_pos(src, "Result", 1), RefRole.TYPE_REF),
        ],
    )


def test_python_ast_roles() -> None:
    src = (
        'import httpx\n@app.get("/")\nclass User(Base):\n'
        "  def f(self, x: Session) -> Result:\n"
        "    s = Session(engine)\n    c = Column(Integer)\n"
        "    h = httpx.AsyncClient()\n    s.add(c)\n    return x.name\n"
    )
    _assert_roles(
        src,
        "python",
        [
            (_pos(src, "httpx", 0), RefRole.IMPORT),
            (_pos(src, "app"), RefRole.DECORATOR),
            (_pos(src, "Base"), RefRole.TYPE_REF),
            (_pos(src, "Session", 0), RefRole.TYPE_REF),
            (_pos(src, "Result"), RefRole.TYPE_REF),
            (_pos(src, "Session", 1), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "Column"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "AsyncClient"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "add"), RefRole.METHOD_CALL),
            (_pos(src, "name"), RefRole.FIELD_READ),
            (_pos(src, "s ="), RefRole.WRITE),
        ],
    )


def test_python_qualified_type_refs() -> None:
    src = (
        "class User(db.Model):\n  pass\n"
        "class Child(Base, orm.Mixin):\n  pass\n"
        "def f(x: sa.Session) -> orm.Result:\n"
        "  self.attr = 1\n  return x.name\n"
    )
    _assert_roles(
        src,
        "python",
        [
            (_pos(src, "Model"), RefRole.TYPE_REF),
            (_pos(src, "Base"), RefRole.TYPE_REF),
            (_pos(src, "Mixin"), RefRole.TYPE_REF),
            (_pos(src, "Session"), RefRole.TYPE_REF),
            (_pos(src, "Result"), RefRole.TYPE_REF),
            (_pos(src, "attr"), RefRole.WRITE),
            (_pos(src, "name"), RefRole.FIELD_READ),
        ],
    )


def test_python_superclass_type_scope() -> None:
    src = "class Generic(orm.Model[T]):\n  pass\nclass Factory(make(cfg.flag)):\n  pass\n"
    _assert_roles(
        src,
        "python",
        [
            (_pos(src, "Model"), RefRole.TYPE_REF),
            (_pos(src, "T]"), RefRole.TYPE_REF),
            (_pos(src, "make"), RefRole.METHOD_CALL),
            (_pos(src, "flag"), RefRole.FIELD_READ),
            (_pos(src, "cfg"), RefRole.UNKNOWN),
        ],
    )


def test_ts_qualified_type_refs() -> None:
    src = (
        "class A extends React.Component implements I.Foo {\n"
        "  item: api.Types.Thing;\n"
        "  run(u: mod.Kind) { const v = row.value; return v; }\n"
        "}\n"
    )
    _assert_roles(
        src,
        "typescript",
        [
            (_pos(src, "Component"), RefRole.TYPE_REF),
            (_pos(src, "Foo"), RefRole.TYPE_REF),
            (_pos(src, "Thing"), RefRole.TYPE_REF),
            (_pos(src, "Kind"), RefRole.TYPE_REF),
            (_pos(src, "value"), RefRole.FIELD_READ),
        ],
    )


def test_python_superclass_keyword_scope() -> None:
    src = (
        "class A(Base, metaclass=Meta):\n  pass\n"
        "class B(Base, registry=settings.registry):\n  pass\n"
    )
    _assert_roles(
        src,
        "python",
        [
            (_pos(src, "Base", 0), RefRole.TYPE_REF),
            (_pos(src, "Meta"), RefRole.TYPE_REF),
            (_pos(src, "metaclass"), RefRole.UNKNOWN),
            (_pos(src, "registry", 0), RefRole.UNKNOWN),
            (_pos(src, "settings"), RefRole.UNKNOWN),
            (_pos(src, "registry", 1), RefRole.FIELD_READ),
        ],
    )


def test_ts_heritage_value_scope() -> None:
    src = (
        "class A extends mixin(cfg.flag) {}\n"
        "class B extends React.Component implements Types.IFace {}\n"
    )
    _assert_roles(
        src,
        "typescript",
        [
            (_pos(src, "mixin"), RefRole.METHOD_CALL),
            (_pos(src, "flag"), RefRole.FIELD_READ),
            (_pos(src, "cfg"), RefRole.UNKNOWN),
            (_pos(src, "Component"), RefRole.TYPE_REF),
            (_pos(src, "Types"), RefRole.TYPE_REF),
            (_pos(src, "IFace"), RefRole.TYPE_REF),
        ],
    )


def test_go_collection_literal_element_types() -> None:
    src = (
        "package main\ntype Foo struct{}\n"
        "var a = []Foo{}\nvar b = map[string]Foo{}\nvar c = &Foo{}\n"
    )
    _assert_roles(
        src,
        "go",
        [
            (_pos(src, "Foo", 0), RefRole.TYPE_REF),
            (_pos(src, "Foo", 1), RefRole.TYPE_REF),
            (_pos(src, "Foo", 2), RefRole.TYPE_REF),
            (_pos(src, "Foo", 3), RefRole.STRUCT_LITERAL),
        ],
    )


def test_go_generic_struct_literals() -> None:
    src = (
        'package main\nimport "example/pkg"\ntype Box[T any] struct{}\n'
        "var a = Box[int]{}\nvar b = pkg.Box[Item]{}\nvar c = []Box[int]{}\n"
    )
    _assert_roles(
        src,
        "go",
        [
            (_pos(src, "Box", 0), RefRole.TYPE_REF),
            (_pos(src, "Box", 1), RefRole.STRUCT_LITERAL),
            (_pos(src, "int", 0), RefRole.TYPE_REF),
            (_pos(src, "pkg", 1), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "Box", 2), RefRole.STRUCT_LITERAL),
            (_pos(src, "Item"), RefRole.TYPE_REF),
            (_pos(src, "Box", 3), RefRole.TYPE_REF),
        ],
    )


def test_ts_tsx_and_utf8_columns() -> None:
    src = (
        'import { Client } from "pkg";\n@Component()\nclass Svc {\n'
        "  run(u: MyType) { const c = new Client(); fetch(u); api.post(c); }\n}\n"
    )
    cases = [
        (_pos(src, "Client", 0), RefRole.IMPORT),
        (_pos(src, "Component"), RefRole.DECORATOR),
        (_pos(src, "MyType"), RefRole.TYPE_REF),
        (_pos(src, "Client", 1), RefRole.CONSTRUCTOR_CALL),
        (_pos(src, "fetch"), RefRole.METHOD_CALL),
        (_pos(src, "post"), RefRole.METHOD_CALL),
    ]
    for lang in ("typescript", "tsx", "javascript"):
        _assert_roles(src, lang, cases)

    utf8 = "/* café 🔥 */ const c = new Client();\n".encode()
    col = LineColumns(utf8).col(0, utf8.index(b"Client"))
    assert classify_ast_roles(utf8, "typescript", [(1, col)]) == {
        (1, col): RefRole.CONSTRUCTOR_CALL
    }
    assert classify_ast_roles(utf8, "other", [(1, col)]) == {(1, col): RefRole.UNKNOWN}
    assert classify_ast_roles(utf8, "typescript", []) == {}
    assert classify_ast_roles(utf8, "typescript", [(99, 0), (1, 999)]) == {
        (99, 0): RefRole.UNKNOWN,
        (1, 999): RefRole.UNKNOWN,
    }


def test_python_qualified_calls_and_module_qualifiers() -> None:
    src = (
        "import httpx\nimport redis\nimport requests\nimport sqlalchemy\n"
        'req = httpx.Request("GET", "https://example.com")\n'
        "client = httpx.AsyncClient()\n"
        'pool = redis.from_url("redis://localhost:6379/0")\n'
        'col = sqlalchemy.Column("id")\n'
        "getter = requests.get\n"
    )
    _assert_roles(
        src,
        "python",
        [
            (_pos(src, "Request"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "AsyncClient"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "from_url"), RefRole.METHOD_CALL),
            (_pos(src, "Column"), RefRole.CONSTRUCTOR_CALL),
            (_pos(src, "requests.get"), RefRole.PACKAGE_QUALIFIER),
            (_pos(src, "get\n"), RefRole.FIELD_READ),
        ],
    )
    qual_positions = [
        _pos(src, "httpx.Request"),
        _pos(src, "httpx.AsyncClient"),
        _pos(src, "redis.from_url"),
        _pos(src, "sqlalchemy.Column"),
        _pos(src, "requests.get"),
    ]
    assert classify_python_call_qualifiers(src, qual_positions) == {
        _pos(src, "httpx.Request"): ("Request", RefRole.CONSTRUCTOR_CALL),
        _pos(src, "httpx.AsyncClient"): ("AsyncClient", RefRole.CONSTRUCTOR_CALL),
        _pos(src, "redis.from_url"): ("from_url", RefRole.METHOD_CALL),
        _pos(src, "sqlalchemy.Column"): ("Column", RefRole.CONSTRUCTOR_CALL),
    }
