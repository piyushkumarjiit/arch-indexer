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
    for sym in ("pycurl.Curl", "aiohttp.ClientSession.post", "undici.fetch", "ureq.post"):
        assert classify_sink(sym) == EXTERNAL_SINK
    assert classify_sink("app.client.axios") is None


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
