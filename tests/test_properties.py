# SPDX-License-Identifier: FSL-1.1-ALv2
"""Generated-input (property-based) tests for delta, route, URL, SCIP and Mermaid code.

Sample shapes come from benchmarks/keys/*.json, tests/fixtures/**/index.scip and
tests/fixtures/graph/sample-graph.json. Every run uses the same generated examples.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from arch_indexer.checks.citations import parse_citation_definitions, relocate_citations_in_text
from arch_indexer.checks.mermaid import validate_mermaid_block
from arch_indexer.core.js_url import (
    _extract_object_property_value,
    _split_top_level_plus,
    resolve_url_expr,
)
from arch_indexer.core.mermaid_gen import generate_diagrams
from arch_indexer.core.route_link import link_calls, normalise_route
from arch_indexer.core.scip_pb2 import (
    UTF8CodeUnitOffsetFromLineStart,
    UTF16CodeUnitOffsetFromLineStart,
    UTF32CodeUnitOffsetFromLineStart,
)
from arch_indexer.plugins.scip import _scip_column_index, parse_scip_symbol
from arch_indexer.storage.state import (
    RepoSnapshot,
    _file_content_sha256,
    _group_symbols,
    compute_delta,
    moved_symbol_moves,
)

settings.register_profile(
    "arch-indexer",
    max_examples=50,
    derandomize=True,
    database=None,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("arch-indexer")

# --- storage/state.py: snapshot delta and citation relocation -------------------------

PATHS = ("src/app.py", "src/util.py", "src/orders/service.py")
FQNAMES = ("app.start", "util.helper", "orders.OrderService.create", "orders.OrderService")


@st.composite
def snapshots(draw: st.DrawFn) -> RepoSnapshot:
    paths = draw(st.lists(st.sampled_from(PATHS), unique=True))
    files = {
        path: {"path": path, "sha256": draw(st.sampled_from("ab")), "module": "src"}
        for path in paths
    }
    symbols = []
    for path in paths:
        for _ in range(draw(st.integers(0, 5))):
            fqname = draw(st.sampled_from(FQNAMES))
            start = draw(st.integers(1, 40))
            symbols.append(
                {
                    "fqname": fqname,
                    "name": fqname.rsplit(".", 1)[-1],
                    "kind": draw(st.sampled_from(("function", "class"))),
                    "file_path": path,
                    "start_line": start,
                    "end_line": start + draw(st.integers(0, 9)),
                    "body_sha256": draw(st.sampled_from("xy")),
                    "visibility": draw(st.sampled_from(("public", "private"))),
                    "decorators_json": draw(st.sampled_from(("[]", '["login_required"]'))),
                }
            )
    return RepoSnapshot(files=files, symbols=_group_symbols(symbols))


def _starts(snapshot: RepoSnapshot) -> Counter[tuple[str, int]]:
    return Counter((key, s["start_line"]) for key, group in snapshot.symbols.items() for s in group)


@given(snapshots(), snapshots())
def test_delta_replayed_on_previous_snapshot_gives_current(
    previous: RepoSnapshot, current: RepoSnapshot
) -> None:
    delta = compute_delta(previous, current)

    files = (set(previous.files) - set(delta.deleted_files)) | set(delta.added_files)
    assert files == set(current.files)
    assert set(delta.modified_files) == {
        path
        for path in set(previous.files) & set(current.files)
        if previous.files[path]["sha256"] != current.files[path]["sha256"]
    }

    def key(symbol: dict[str, Any]) -> str:
        return f"{symbol['file_path']}::{symbol['fqname']}::{symbol['kind']}"

    starts = _starts(previous)
    starts.subtract((key(s), s["start_line"]) for s in delta.deleted_symbols)
    starts.subtract((key(s), s["from_line"]) for s in delta.moved_symbols)
    starts.subtract((key(s), s["previous_start_line"]) for s in delta.modified_symbols)
    assert min(starts.values(), default=0) >= 0
    for group in (delta.added_symbols, delta.moved_symbols, delta.modified_symbols):
        starts.update((key(s), s["start_line"]) for s in group)
    assert +starts == _starts(current)


@given(snapshots())
def test_state_json_round_trip_reports_no_changes(snapshot: RepoSnapshot) -> None:
    payload = snapshot.to_state_payload(repo_id="r", module_sections={}, diagram_hashes={})
    restored = RepoSnapshot.from_state(json.loads(json.dumps(payload)))
    assert restored == snapshot
    assert compute_delta(restored, snapshot).is_empty()


SOURCES = {
    "src/app.py": (
        ("import os", "X = 'a # b'", "def f(a):", "    return a + 1", "f(X)"),
        ("# note", "    # indented", "", "   "),
    ),
    "src/app.ts": (
        ("const u = '/api//x';", "export function f(a) {", "  return a + 1;", "}", "f(u);"),
        ("// note", "  /* block */", "", "\t"),
    ),
    "src/main.go": (
        ("package main", 'const u = "/api//x"', "func f(a int) int {", "\treturn a + 1", "}"),
        ("// note", "\t/* block */", "", "  "),
    ),
}


@given(st.data(), st.sampled_from(sorted(SOURCES)))
def test_content_hash_ignores_comments_and_blanks_but_not_code(
    data: st.DataObject, path: str
) -> None:
    code, noise = SOURCES[path]
    noise_lines = st.lists(st.sampled_from(noise), max_size=3)
    padded: list[str] = []
    for line in code:
        padded += data.draw(noise_lines)
        padded.append(line + data.draw(st.sampled_from(("", " ", "\t"))))
    padded += data.draw(noise_lines)
    base = _file_content_sha256("\n".join(code).encode(), path)
    assert _file_content_sha256("\n".join(padded).encode(), path) == base

    index = data.draw(st.integers(0, len(code) - 1))
    for changed_line in ((), (" " + code[index],)):
        changed = "\n".join((*code[:index], *changed_line, *code[index + 1 :]))
        assert _file_content_sha256(changed.encode(), path) != base


@given(st.lists(st.tuples(st.integers(0, 6), st.integers(0, 6), st.integers(1, 6)), min_size=1))
def test_relocated_citations_follow_their_symbol(spec: list[tuple[int, int, int]]) -> None:
    """Each item is (blank lines before, extra lines inserted before, symbol length)."""
    before, after, doc, expected = [], [], [], {}
    old_line = new_line = 1
    for number, (gap, inserted, length) in enumerate(spec):
        old_line += gap
        new_line += gap + inserted
        for start, target in ((old_line, before), (new_line, after)):
            target.append(
                {
                    "fqname": f"app.f{number}",
                    "name": f"f{number}",
                    "kind": "function",
                    "file_path": "src/app.py",
                    "start_line": start,
                    "end_line": start + length - 1,
                    "body_sha256": "x",
                }
            )
        for offset in range(length):
            cite = f"{number}-{offset}"
            doc.append(f"[^{cite}]: `src/app.py:{old_line + offset}` — `f{number}`")
            expected[cite] = ("src/app.py", new_line + offset, f"f{number}")
        old_line += length
        new_line += length
    delta = compute_delta(
        RepoSnapshot(symbols=_group_symbols(before)), RepoSnapshot(symbols=_group_symbols(after))
    )
    text, _ = relocate_citations_in_text("\n".join(doc) + "\n", moved_symbol_moves(delta))
    assert parse_citation_definitions(text) == expected


# --- core/route_link.py: route normalisation and caller matching ----------------------

LITERALS = (
    "api",
    "v1",
    "articles",
    "reset_password",
    "access-token",
    "robots.txt",
    "memos.api.AuthService",
    "ai:transcribe",
    "2fa",
    ".well-known",
    "_health",
)
PARAMS = (
    "{slug}",
    ":username",
    "<provider_id>",
    "<int:audience_id>",
    "{role_id:uuid}",
    "${id}",
    "{tag}.{fmt}",
    "stream.{container}",
    "{name}:getStats",
)
# None marks a parameter segment; each rendering picks its own parameter syntax.
route_shapes = st.lists(st.sampled_from((*LITERALS, None)), min_size=1, max_size=7)


@given(st.data(), route_shapes)
def test_normalise_route_ignores_param_syntax_host_and_query(
    data: st.DataObject, shape: list[str | None]
) -> None:
    segments = [seg or data.draw(st.sampled_from(PARAMS)) for seg in shape]
    host = data.draw(st.sampled_from(("", "https://api.example.com", "http://localhost:8080")))
    tail = data.draw(st.sampled_from(("", "/", "?page=1&q=a/b", "#top", "${q ? `?q=${q}` : ''}")))
    if tail.startswith("$") and shape[-1] is None:
        tail = ""
    expected = [seg or "*" for seg in shape]
    normalised = normalise_route(host + "/" + "/".join(segments) + tail)
    assert normalised == expected
    assert normalise_route("/" + "/".join(normalised)) == normalised


# Few distinct segments, so that generated routes share prefixes and suffixes and compete.
rival_shapes = st.lists(st.sampled_from(("api", "v1", "articles", None)), min_size=1, max_size=4)
route_tables = st.lists(rival_shapes.filter(any), min_size=1, max_size=6, unique_by=tuple)


def _entries(shapes: list[list[str | None]]) -> list[dict[str, Any]]:
    return [
        {
            "id": f"ep:{index}",
            "file": f"be/routes{index % 2}.py",
            "method": "GET",
            "path": "/" + "/".join(seg or "{id}" for seg in shape),
        }
        for index, shape in enumerate(shapes)
    ]


def _call(shape: list[str | None], line: int) -> dict[str, Any]:
    path = "/" + "/".join(seg or f"value-{index}" for index, seg in enumerate(shape))
    return {
        "source_id": f"fe:{line}",
        "file": "fe/a.ts",
        "line": line,
        "method": "GET",
        "path": path,
    }


@given(route_tables, st.data())
def test_call_built_from_a_route_links_to_that_route(
    shapes: list[list[str | None]], data: st.DataObject
) -> None:
    index = data.draw(st.integers(0, len(shapes) - 1))
    edges = link_calls([_call(shapes[index], 1)], _entries(shapes))
    assert [edge["target"] for edge in edges] == [f"ep:{index}"]


@given(route_tables, st.data())
def test_link_calls_does_not_depend_on_input_order(
    shapes: list[list[str | None]], data: st.DataObject
) -> None:
    """Calls drop leading route segments, as clients with a configured base URL do."""
    picks = st.lists(st.tuples(st.sampled_from(shapes), st.integers(0, 2)), min_size=1, max_size=8)
    calls = [_call(shape[drop:], line) for line, (shape, drop) in enumerate(data.draw(picks), 1)]
    entries = _entries(shapes)
    shuffled_calls = data.draw(st.permutations(calls))
    shuffled_entries = data.draw(st.permutations(entries))
    assert link_calls(shuffled_calls, shuffled_entries) == link_calls(calls, entries)


# --- core/js_url.py: JS/TS URL expression scanning ------------------------------------

CONSTS = {"BASE": "/api/v1", "HOST": "https://api.example.com", "ORDERS": "`${BASE}/orders`"}
CONST_VALUES = {**CONSTS, "ORDERS": "/api/v1/orders"}
url_text = st.sampled_from(
    ("/items", "/a+b", "/as/satisfies", "/x(1)", "/batches/", "/it's", "/find?q=save as draft")
)


def _quote(text: str) -> str:
    return '"' + text + '"' if "'" in text else "'" + text + "'"


# (source text, resolved value) pairs for one operand of a ``+`` expression.
url_operands = st.one_of(
    url_text.map(lambda text: (_quote(text), text)),
    url_text.map(lambda text: (f"`{text}`", text)),
    st.sampled_from(sorted(CONSTS)).map(lambda name: (name, CONST_VALUES[name])),
    st.tuples(st.sampled_from(sorted(CONSTS)), url_text).map(
        lambda pair: (f"`${{{pair[0]}}}{pair[1]}`", CONST_VALUES[pair[0]] + pair[1])
    ),
    url_text.map(lambda text: (f"`{text}/${{enc(id, '}}')}}/x`", f"{text}/{{param}}/x")),
)
casts = st.sampled_from(("{}", "({})", "{} as any", "({} as unknown as string)!"))


@given(st.lists(url_operands, min_size=1, max_size=4), casts)
def test_resolve_url_expr_matches_the_concatenated_value(
    operands: list[tuple[str, str]], cast: str
) -> None:
    expr = cast.replace("{}", " + ".join(source for source, _ in operands))
    assert resolve_url_expr(expr, CONSTS) == "".join(value for _, value in operands)


js_values = st.recursive(
    st.sampled_from(("id", "42", "'a, b'", '"}"', "`/x/${f({a: 1}, '}')}`", "'it\\'s'", "'a+b'")),
    lambda inner: st.one_of(
        st.lists(inner, max_size=3).map(lambda items: "[" + ", ".join(items) + "]"),
        st.lists(inner, max_size=3).map(lambda items: "f(" + ", ".join(items) + ")"),
        st.lists(inner, min_size=1, max_size=3).map(
            lambda items: "{" + ", ".join(f"url{i}: {v}" for i, v in enumerate(items)) + "}"
        ),
        st.tuples(st.sampled_from(("(%s + %s)", "[%s + %s]", "{url: %s + %s}")), inner, inner).map(
            lambda item: item[0] % item[1:]
        ),
    ),
    max_leaves=8,
)


@given(st.lists(js_values, min_size=1, max_size=5))
def test_split_top_level_plus_inverts_join(parts: list[str]) -> None:
    assert _split_top_level_plus(" + ".join(parts)) == parts


@given(
    st.dictionaries(
        st.sampled_from(("url", "method", "data", "headers")), js_values, min_size=1, max_size=4
    )
)
def test_extract_object_property_returns_each_written_value(props: dict[str, str]) -> None:
    text = "{ " + ", ".join(f"{key}: {value}" for key, value in props.items()) + " }"
    for key in ("url", "method", "data", "headers"):
        assert _extract_object_property_value(text, key) == props.get(key)


# --- plugins/scip.py: symbol strings and column offsets -------------------------------

scip_names = st.sampled_from(
    ("src.app", "component.tsx", "App", "main", "__init__", "a`b", "with space", "String")
)
SCIP_PACKAGES = (
    "scip-python python python-fixture 0.1.0 ",
    "semanticdb maven maven/com.example/demo 1.0.0 ",
    "semanticdb maven . . ",
    "scip-typescript npm my  pkg 1.0.0 ",
)
SCIP_KINDS = {"/": "module", ":": "module", "#": "class", ".": "variable", "().": "function"}


@given(
    st.sampled_from(SCIP_PACKAGES),
    st.lists(st.tuples(scip_names, st.sampled_from(sorted(SCIP_KINDS))), min_size=1, max_size=5),
)
def test_parse_scip_symbol_recovers_names_and_kind(
    package: str, descriptors: list[tuple[str, str]]
) -> None:
    def escape(name: str) -> str:
        return name if name.replace("_", "a").isalnum() else "`" + name.replace("`", "``") + "`"

    symbol = package + "".join(escape(name) + suffix for name, suffix in descriptors)
    names = [name for name, _ in descriptors]
    suffix = descriptors[-1][1]
    kind = SCIP_KINDS[suffix]
    if suffix == "()." and len(descriptors) > 1 and descriptors[-2][1] == "#":
        kind = "method"
    assert parse_scip_symbol(symbol) == (names[-1], ".".join(names), kind, suffix)


@given(st.text(st.sampled_from("ab \té中\U0001f600"), max_size=20), st.data())
def test_scip_column_index_inverts_each_encoding(line: str, data: st.DataObject) -> None:
    index = data.draw(st.integers(0, len(line)))
    prefix = line[:index]
    columns = {
        UTF8CodeUnitOffsetFromLineStart: len(prefix.encode("utf-8")),
        UTF16CodeUnitOffsetFromLineStart: len(prefix.encode("utf-16-le")) // 2,
        UTF32CodeUnitOffsetFromLineStart: len(prefix),
    }
    for encoding, column in columns.items():
        assert _scip_column_index(line, column, encoding) == index


# --- core/mermaid_gen.py: generated diagrams against checks/mermaid.py ----------------

labels = st.one_of(
    st.sampled_from(
        ("POST /api/auth/login", "GET /api/orders/:id", "Checkout Page (Web)", "end", "a|b", 'x"]y')
    ),
    st.text(st.sampled_from('aZ9 "[]|(){}<>;:#%\\\n\té中\U0001f600'), max_size=70),
)


@st.composite
def graphs(draw: st.DrawFn) -> dict[str, Any]:
    modules = [
        {"id": f"mod:{name}", "name": name, "file_count": 1}
        for name in draw(st.lists(st.sampled_from(("auth", "orders", "a.b")), unique=True))
    ]
    nodes = [
        {
            "id": f"sym:{index}:{draw(labels)}",
            "kind": draw(st.sampled_from(("entrypoint", "frontend_caller", "service"))),
            "label": draw(labels),
            "module_id": draw(st.sampled_from([m["id"] for m in modules] or ["mod:none"])),
            "metadata": {"route": draw(labels), "auth": draw(st.lists(labels, max_size=2))},
        }
        for index in range(draw(st.integers(0, 8)))
    ]
    stores = [{"id": "ds:postgres:orders", "kind": "sql", "label": draw(labels)}]
    sinks = [{"id": "ext:stripe", "kind": "http_api", "label": draw(labels)}]
    ids = [item["id"] for item in (*nodes, *stores, *sinks)]
    kinds = st.sampled_from(("calls", "reads", "writes", "http_request"))
    pairs = st.tuples(st.sampled_from(ids), st.sampled_from(ids), kinds)
    edges = [
        {"source": source, "target": target, "kind": kind}
        for source, target, kind in draw(st.lists(pairs, max_size=15))
    ]
    return {
        "modules": modules,
        "nodes": nodes,
        "edges": edges,
        "data_stores": stores,
        "external_sinks": sinks,
    }


@given(graphs(), st.integers(2, 8), st.integers(1, 8), st.data())
def test_generated_diagrams_are_valid_bounded_and_order_independent(
    graph: dict[str, Any], max_nodes: int, max_edges: int, data: st.DataObject
) -> None:
    diagrams = generate_diagrams(graph, max_nodes, max_edges)
    for diagram_id, code in diagrams.items():
        lines = code.split("\n")
        assert validate_mermaid_block(lines, diagram_id, 1) == []
        edge_count = sum("-->|" in line and '["' not in line for line in lines)
        node_count = sum('["' in line for line in lines)
        assert node_count <= max_nodes
        assert edge_count <= max_edges
    shuffled = {key: data.draw(st.permutations(rows)) for key, rows in graph.items()}
    assert generate_diagrams(shuffled, max_nodes, max_edges) == diagrams
