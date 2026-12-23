# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for A-8a: outbound HTTP & cloud/storage SDK external sink rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from arch_indexer.core.config import RepoCachePaths
from arch_indexer.core.graph_rules import classify_token_rule
from arch_indexer.graph import build_graph
from arch_indexer.indexer import run_index
from arch_indexer.known_symbols import EXTERNAL_SINK, classify_sink
from arch_indexer.store import IndexStore


@pytest.mark.parametrize(
    ("eco", "pos", "neg", "canonical"),
    [
        ("pypi", "pycurl.Curl", "acme.pycurl_helper.get", "http"),
        ("pypi", "aiohttp.ClientSession.get", "aiohttp.web.Application", "http"),
        ("pypi", "urllib3.PoolManager.request", "acme.urllib3_helper.get", "http"),
        ("npm", "undici.request", "acme.undici_helper", "http"),
        ("npm", "node-fetch", "acme.node-fetch-helper", "http"),
        ("go", "net/http.Client.Do", "net/http.ListenAndServe", "http"),
        ("go", "golang.org/x/oauth2.Config.Exchange", "github.com/acme/oauth2_helper", "oauth2"),
        ("maven", "java.net.http.HttpClient.send", "com.acme.http.Foo", "http"),
        ("nuget", "RestSharp.RestClient", "Acme.RestSharpHelper.Get", "http"),
        ("nuget", "Flurl.Http.FlurlClient", "Acme.FlurlHelper.Get", "http"),
        ("cargo", "ureq::get", "my_ureq_helper::get", "http"),
    ],
)
def test_outbound_http_rules_per_language(eco: str, pos: str, neg: str, canonical: str) -> None:
    hit = classify_token_rule(pos, ecosystem=eco)
    assert hit is not None and hit[0] == "sink" and hit[2] == canonical
    assert classify_token_rule(neg, ecosystem=eco) is None


def test_known_symbols_outbound_http_classification() -> None:
    for sym in (
        "pycurl.Curl",
        "aiohttp.ClientSession.post",
        "undici.fetch",
        "ureq.post",
        "golang.org/x/oauth2.Config.Exchange",
    ):
        assert classify_sink(sym) == EXTERNAL_SINK
    assert classify_sink("app.client.axios") is None
    assert classify_sink("github.com/acme/oauth2_helper") is None


def test_multiline_dict_url_and_backend_http_wrapper_propagation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "lib").mkdir(parents=True)
    (repo / "lib" / "curl.py").write_text(
        "import pycurl\n\ndef post(url: str) -> None:\n"
        '    """Example: http://example.org"""\n'
        "    c = pycurl.Curl()\n    c.setopt(pycurl.URL, url)\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "from lib import curl\n\n"
        '_ENDPOINTS = {\n    "gh": "https://github.com/login/oauth/access_token",\n}\n\n'
        "def refresh(name: str) -> None:\n"
        "    ep = _ENDPOINTS.get(name)\n    if ep:\n        curl.post(ep)\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, repo)
    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    assert "ext:host:github.com" in sink_targets
    assert "ext:host:example.org" not in sink_targets


def test_python_multiline_strings_and_docstrings_preserve_url_bindings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "client.py").write_text(
        "\"\"\"\nDoc with '''embedded''' quotes and http://example.org\n\"\"\"\n"
        'PROMPT = """\nhello\n"""\n'
        'API_URL = "https://api.openai.com/v1/chat"\n\n'
        "import requests\n\n"
        "def send() -> None:\n"
        "    requests.post(API_URL, data=PROMPT)\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, repo)
    sink_targets = {e["target"] for e in graph.get("edges", []) if e.get("kind") == "http_request"}
    assert "ext:host:api.openai.com" in sink_targets
    assert "ext:host:example.org" not in sink_targets


def test_wrapper_propagation_multiple_hosts_and_closed_dict_boundary(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "lib").mkdir(parents=True)
    (repo / "lib" / "curl.py").write_text(
        "import pycurl\n\n"
        "def post(url: str) -> None:\n"
        "    c = pycurl.Curl()\n"
        "    c.setopt(pycurl.URL, url)\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "from lib import curl\n\n"
        '_OTHER = {\n    "a": 1,\n}\n'
        'URLS = (\n    "https://unused.example.com",\n)\n'
        'GH_URL = "https://github.com/api"\n'
        'STRIPE_URL = "https://api.stripe.com/v1/charges"\n\n'
        "def sync_both() -> None:\n"
        "    curl.post(GH_URL)\n"
        "    curl.post(STRIPE_URL)\n\n"
        "def local_wrapper(url: str) -> None:\n"
        '    local = "http://localhost:8080/health"\n'
        "    curl.post(url or local)\n\n"
        "def caller() -> None:\n"
        '    local_wrapper("https://api.twilio.com/2010")\n',
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, repo)
    edges_by_source: dict[str, set[str]] = {}
    for e in graph.get("edges", []):
        if e.get("kind") == "http_request":
            edges_by_source.setdefault(e["source"], set()).add(e["target"])
    sync_targets = {
        t for src, ts in edges_by_source.items() if src.endswith(".sync_both") for t in ts
    }
    assert "ext:host:github.com" in sync_targets
    assert "ext:host:api.stripe.com" in sync_targets
    caller_targets = {
        t for src, ts in edges_by_source.items() if src.endswith(".caller") for t in ts
    }
    assert "ext:host:api.twilio.com" in caller_targets
    local_targets = {
        t for src, ts in edges_by_source.items() if src.endswith(".local_wrapper") for t in ts
    }
    assert "ext:http" not in local_targets


def test_go_unrelated_do_not_classified_as_http_sink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")
    (repo / "handler.go").write_text(
        'package svc\n\nimport (\n    "net/http"\n    "sync"\n)\n\n'
        "var initOnce sync.Once\n\n"
        "func Handle(w http.ResponseWriter, r *http.Request) {\n"
        "    initOnce.Do(func() {})\n"
        "    w.WriteHeader(http.StatusOK)\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "client.go").write_text(
        'package svc\n\nimport (\n    "context"\n    "net/http"\n)\n\n'
        "type APIClient struct{ httpClient *http.Client }\n\n"
        "func (c *APIClient) Send(ctx context.Context) error {\n"
        '    req, err := http.NewRequestWithContext(ctx, "GET", '
        '"https://api.github.com/user", nil)\n'
        "    if err != nil {\n        return err\n    }\n"
        "    _, err = c.httpClient.Do(req)\n"
        "    return err\n"
        "}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, repo)
    http_edges = [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]
    handler_edges = [e for e in http_edges if e["source"].endswith(".Handle")]
    send_targets = {e["target"] for e in http_edges if e["source"].endswith(".Send")}
    assert handler_edges == []
    assert "ext:host:api.github.com" in send_targets
