"""Java send-wrapper propagation: requests issued inside in-repo wrappers land on callers.

Cases are reduced from ACP (`OtdsRestClient.send`, `DocumentumLsRestClient.sendText*`,
`HashicorpVaultSecretProvider.send`, request-builder helpers).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from arch_indexer.graph import build_graph
from arch_indexer.rule_engine import (
    _parse_boundary_rule,
    is_request_call,
    load_builtin_boundary_rules,
)
from arch_indexer.store import IndexStore


def _file(path: str) -> dict[str, Any]:
    return {
        "path": path,
        "language": "java",
        "sha256": "c" * 64,
        "line_count": 200,
        "module": "mod.app",
        "tier": "tree-sitter",
        "ecosystem": "maven",
    }


def _method(fqname: str, path: str, start: int, end: int) -> dict[str, Any]:
    return {
        "fqname": fqname,
        "name": fqname.rsplit(".", 1)[-1],
        "kind": "method",
        "file_path": path,
        "start_line": start,
        "end_line": end,
        "body_sha256": "c" * 64,
    }


def _call_fact(
    path: str,
    line: int,
    enclosing: str,
    callee: str,
    params: list[str],
    args: list[tuple[str, str]],
) -> dict[str, Any]:
    return {
        "kind": "call",
        "file_path": path,
        "line": line,
        "col": 8,
        "end_line": line,
        "enclosing_fqname": enclosing,
        "name_text": callee.rsplit(".", 1)[-1],
        "name_fqname": callee,
        "receiver_text": None,
        "args_json": json.dumps(
            [{"kind": kind, "pos": i, "text": text} for i, (kind, text) in enumerate(args)]
        ),
        "extra_json": json.dumps({"enclosing_params": params}),
    }


def _call_ref(fqname: str, path: str, line: int) -> dict[str, Any]:
    return {"symbol_fqname": fqname, "file_path": path, "line": line, "col": 12, "ref_kind": "call"}


def _http_send_ref(path: str, line: int) -> dict[str, Any]:
    return {
        "file_path": path,
        "line": line,
        "raw_symbol": "java.net.http.HttpClient.send",
        "language": "java",
        "ref_kind": "call",
    }


def _http_edges(graph: dict[str, Any]) -> set[tuple[str, str, int]]:
    return {
        (edge["source"].rsplit(".", 1)[-1], edge["file"], edge["line"])
        for edge in graph["edges"]
        if edge["kind"] == "http_request" and edge["target"] == "ext:http"
    }


def _build(
    tmp_path: Path,
    *,
    files: list[str],
    symbols: list[dict[str, Any]],
    facts: list[dict[str, Any]],
    refs: list[dict[str, Any]],
    unresolved: list[dict[str, Any]],
    config: str | None = None,
) -> dict[str, Any]:
    repo = tmp_path / "repo"
    repo.mkdir()
    if config is not None:
        (repo / ".arch-indexer.toml").write_text(config, encoding="utf-8")
    with IndexStore(tmp_path / "s.db") as store:
        store.insert_files([_file(path) for path in files])
        store.insert_symbols(symbols)
        store.insert_facts(facts)
        store.insert_references(refs)
        store.insert_unresolved_refs(unresolved)
        return build_graph(store, repo)


OTDS = "com.acme.otds"
CLIENT = "src/OtdsRestClient.java"
TOKENS = "src/OtdsBootstrapTokenService.java"


def test_otds_rest_client_send_forwards_request_param_to_bootstrap_token_service(
    tmp_path: Path,
) -> None:
    graph = _build(
        tmp_path,
        files=[CLIENT, TOKENS],
        symbols=[
            _method(f"{OTDS}.OtdsRestClient.send", CLIENT, 65, 74),
            _method(f"{OTDS}.OtdsBootstrapTokenService.fetchToken", TOKENS, 40, 60),
        ],
        facts=[
            _call_fact(
                CLIENT,
                67,
                f"{OTDS}.OtdsRestClient.send",
                "java.net.http.HttpClient.send",
                ["request", "action"],
                [("ref", "request"), ("other", "HttpResponse.BodyHandlers.ofString()")],
            )
        ],
        refs=[_call_ref(f"{OTDS}.OtdsRestClient.send", TOKENS, 52)],
        unresolved=[_http_send_ref(CLIENT, 67)],
    )
    assert _http_edges(graph) == {("send", CLIENT, 67), ("fetchToken", TOKENS, 52)}


def test_documentum_send_text_chain_propagates_three_wrapper_levels_only(tmp_path: Path) -> None:
    path = "src/DocumentumLsRestClient.java"
    owner = "com.acme.lsqm.DocumentumLsRestClient"
    graph = _build(
        tmp_path,
        files=[path],
        symbols=[
            _method(f"{owner}.sendTextInternal", path, 960, 1000),
            _method(f"{owner}.sendText", path, 931, 942),
            _method(f"{owner}.sendJson", path, 925, 928),
            _method(f"{owner}.fetchJson", path, 880, 890),
            _method(f"{owner}.listCabinets", path, 800, 810),
        ],
        facts=[
            _call_fact(
                path,
                980,
                f"{owner}.sendTextInternal",
                "java.net.http.HttpClient.send",
                ["connection", "request"],
                [("ref", "request"), ("other", "BodyHandlers.ofString()")],
            ),
            _call_fact(
                path,
                940,
                f"{owner}.sendText",
                f"{owner}.sendTextInternal",
                ["connection", "url", "method"],
                [("ref", "connection"), ("other", "URI.create(url)"), ("ref", "method")],
            ),
            _call_fact(
                path,
                927,
                f"{owner}.sendJson",
                f"{owner}.sendText",
                ["connection", "url", "method"],
                [("ref", "connection"), ("ref", "url"), ("ref", "method")],
            ),
            # A fourth forwarding layer is beyond the depth limit: not a wrapper.
            _call_fact(
                path,
                885,
                f"{owner}.fetchJson",
                f"{owner}.sendJson",
                ["connection", "url"],
                [("ref", "connection"), ("ref", "url"), ("literal", '"GET"')],
            ),
        ],
        refs=[
            _call_ref(f"{owner}.sendTextInternal", path, 940),
            _call_ref(f"{owner}.sendText", path, 927),
            _call_ref(f"{owner}.sendJson", path, 885),
            _call_ref(f"{owner}.fetchJson", path, 805),
        ],
        unresolved=[_http_send_ref(path, 980)],
    )
    assert _http_edges(graph) == {
        ("sendTextInternal", path, 980),
        ("sendText", path, 940),
        ("sendJson", path, 927),
        ("fetchJson", path, 885),
    }


def test_hashicorp_store_call_site_is_attributed_but_field_send_is_not_a_wrapper(
    tmp_path: Path,
) -> None:
    path = "src/HashicorpVaultSecretProvider.java"
    owner = "com.acme.env.HashicorpVaultSecretProvider"
    graph = _build(
        tmp_path,
        files=[path],
        symbols=[
            _method(f"{owner}.send", path, 148, 156),
            _method(f"{owner}.store", path, 110, 135),
            _method(f"{owner}.healthCheck", path, 170, 180),
            _method(f"{owner}.probe", path, 190, 195),
        ],
        facts=[
            _call_fact(
                path,
                150,
                f"{owner}.send",
                "java.net.http.HttpClient.send",
                ["request"],
                [("ref", "request"), ("other", "HttpResponse.BodyHandlers.ofString()")],
            ),
            # store builds the request inline: it calls the wrapper but forwards no param.
            _call_fact(
                path,
                132,
                f"{owner}.store",
                f"{owner}.send",
                ["environmentId", "secret"],
                [("other", 'request("POST",dataUrl(location),body)')],
            ),
            # healthCheck sends a field-held request: it issues HTTP but is not a wrapper.
            _call_fact(
                path,
                175,
                f"{owner}.healthCheck",
                "java.net.http.HttpClient.send",
                [],
                [("ref", "healthRequest"), ("other", "BodyHandlers.discarding()")],
            ),
        ],
        refs=[
            _call_ref(f"{owner}.send", path, 132),
            _call_ref(f"{owner}.healthCheck", path, 192),
        ],
        unresolved=[_http_send_ref(path, 150), _http_send_ref(path, 175)],
    )
    assert _http_edges(graph) == {
        ("send", path, 150),
        ("store", path, 132),
        ("healthCheck", path, 175),
    }


def test_wrapper_hitting_two_request_calls_attributes_every_target_to_its_callers(
    tmp_path: Path,
) -> None:
    path = "src/CompositeClient.java"
    owner = "com.acme.otds.CompositeClient"
    caller = "com.acme.otds.OtdsBootstrapTokenService"
    graph = _build(
        tmp_path,
        files=[path],
        symbols=[
            _method(f"{owner}.send", path, 10, 20),
            _method(f"{owner}.sendAcme", path, 22, 28),
            _method(f"{owner}.post", path, 30, 40),
            _method(f"{caller}.fetchToken", path, 50, 60),
        ],
        facts=[
            _call_fact(
                path,
                15,
                f"{owner}.send",
                "java.net.http.HttpClient.send",
                ["request"],
                [("ref", "request")],
            ),
            _call_fact(
                path,
                16,
                f"{owner}.send",
                "com.acme.http.AcmeClient.callJson",
                ["request"],
                [("ref", "request")],
            ),
            _call_fact(
                path,
                24,
                f"{owner}.sendAcme",
                "com.acme.http.AcmeClient.callJson",
                ["request"],
                [("ref", "request")],
            ),
            _call_fact(
                path,
                35,
                f"{owner}.post",
                f"{owner}.send",
                ["request"],
                [("ref", "request")],
            ),
            _call_fact(
                path,
                36,
                f"{owner}.post",
                f"{owner}.sendAcme",
                ["request"],
                [("ref", "request")],
            ),
        ],
        refs=[_call_ref(f"{owner}.send", path, 55), _call_ref(f"{owner}.post", path, 56)],
        unresolved=[_http_send_ref(path, 15)],
        config=(
            "[[rule]]\n"
            'id = "repo:acme-http"\n'
            'kind = "external"\n'
            'boundary_kind = "http_api"\n'
            'canonical = "acme"\n'
            'label = "Acme HTTP"\n'
            'match = { package = "com.acme.http" }\n'
            'ecosystems = ["maven"]\n'
            'request_calls = ["AcmeClient.call*"]\n'
        ),
    )
    caller_edges = {
        edge["target"]: edge
        for edge in graph["edges"]
        if edge["source"].rsplit(".", 1)[-1] == "fetchToken"
        and edge["target"].startswith(("ext:", "ds:"))
    }
    assert set(caller_edges) == {"ext:http", "ext:acme"}
    for target in ("ext:http", "ext:acme"):
        assert caller_edges[target]["kind"] == "http_request"
        assert caller_edges[target]["metadata"]["sites"] == [f"{path}:55", f"{path}:56"]


def test_request_builder_helper_forwarding_a_param_is_not_a_send_wrapper(tmp_path: Path) -> None:
    path = "src/OtdsRestClient.java"
    graph = _build(
        tmp_path,
        files=[path],
        symbols=[
            _method(f"{OTDS}.OtdsRestClient.buildRequest", path, 80, 90),
            _method(f"{OTDS}.OtdsRestClient.listUsers", path, 100, 110),
        ],
        facts=[
            _call_fact(
                path,
                82,
                f"{OTDS}.OtdsRestClient.buildRequest",
                "java.net.http.HttpRequest.newBuilder",
                ["uri"],
                [("ref", "uri")],
            )
        ],
        refs=[_call_ref(f"{OTDS}.OtdsRestClient.buildRequest", path, 104)],
        unresolved=[
            {
                "file_path": path,
                "line": 82,
                "raw_symbol": "java.net.http.HttpRequest.newBuilder",
                "language": "java",
                "ref_kind": "call",
            }
        ],
    )
    assert ("listUsers", path, 104) not in _http_edges(graph)


def _builtin(rule_id: str):
    return next(rule for rule in load_builtin_boundary_rules() if rule.id == rule_id)


def test_builtin_request_calls_separate_sending_from_building_acp_http_clients() -> None:
    jdk = _builtin("builtin:java.net.http")
    assert is_request_call(jdk, "java.net.http.HttpClient.send")
    assert is_request_call(jdk, "java.net.http.HttpClient.sendAsync")
    assert not is_request_call(jdk, "java.net.http.HttpRequest.newBuilder")
    assert not is_request_call(jdk, "java.net.http.HttpClient.newBuilder")
    spring = _builtin("builtin:org.springframework.web.client")
    assert is_request_call(spring, "org.springframework.web.client.RestTemplate.getForObject")
    assert is_request_call(
        spring, "org.springframework.web.client.RestClient.RequestHeadersSpec.retrieve"
    )
    assert not is_request_call(spring, "org.springframework.web.client.RestClient.get")


def test_request_calls_must_be_a_list_of_non_empty_strings() -> None:
    base = {
        "id": "repo:acme-http",
        "kind": "external",
        "boundary_kind": "http_api",
        "label": "Acme HTTP",
        "match": {"package": "com.acme.http"},
    }
    rule = _parse_boundary_rule({**base, "request_calls": ["AcmeClient.call*"]}, source="repo")
    assert rule.request_calls == ("AcmeClient.call*",)
    assert is_request_call(rule, "com.acme.http.AcmeClient.callJson")
    assert _parse_boundary_rule(base, source="repo").request_calls == ()
    with pytest.raises(ValueError, match="request_calls"):
        _parse_boundary_rule({**base, "request_calls": "AcmeClient.call"}, source="repo")
    with pytest.raises(ValueError, match="request_calls"):
        _parse_boundary_rule({**base, "request_calls": [""]}, source="repo")
