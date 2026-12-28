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


def _index_and_build_go(tmp_path: Path, files: dict[str, str]) -> dict:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        return build_graph(store, repo)


def test_go_newrequest_sent_in_same_function_and_one_call_per_request(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "client.go": (
                'package svc\n\nimport "net/http"\n\n'
                "type Client struct{ hc *http.Client }\n\n"
                "func (c *Client) SendOnce() error {\n"
                '    req, err := http.NewRequest("GET", "https://api.example.com/v1", nil)\n'
                "    if err != nil {\n        return err\n    }\n"
                "    _, err = c.hc.Do(req)\n"
                "    return err\n"
                "}\n"
            )
        },
    )
    http_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".SendOnce")
    ]
    assert len(http_edges) == 1
    assert http_edges[0]["target"] == "ext:host:api.example.com"
    assert http_edges[0].get("metadata", {}).get("site_count", 1) == 1


def test_go_newrequest_built_and_never_sent_not_counted(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "client.go": (
                'package svc\n\nimport "net/http"\n\n'
                "func OtherSend(c *http.Client, r *http.Request) { c.Do(r) }\n\n"
                "func BuildOnly() *http.Request {\n"
                '    req, _ := http.NewRequest("GET", "https://unused.example.com/x", nil)\n'
                "    return req\n"
                "}\n"
            )
        },
    )
    build_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".BuildOnly")
    ]
    assert build_edges == []


def test_go_newrequest_servehttp_and_httptest_not_counted(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "proxy.go": (
                'package svc\n\nimport (\n    "net/http"\n    "net/http/httptest"\n)\n\n'
                "func RealSend(c *http.Client, r *http.Request) { c.Do(r) }\n\n"
                "func DispatchLocal(h http.Handler, w http.ResponseWriter) {\n"
                '    req, _ := http.NewRequest("GET", "/internal", nil)\n'
                "    h.ServeHTTP(w, req)\n"
                "}\n\n"
                "func HttptestBuild(c *http.Client) {\n"
                '    req := httptest.NewRequest("GET", "/test", nil)\n'
                "    c.Do(req)\n"
                "}\n"
            )
        },
    )
    http_edges = [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]
    assert [e for e in http_edges if e["source"].endswith(".DispatchLocal")] == []
    assert [e for e in http_edges if e["source"].endswith(".HttptestBuild")] == []


def test_go_project_newrequest_not_counted(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "custom.go": (
                'package svc\n\nimport "net/http"\n\n'
                "type MyReq struct{}\n"
                "func NewRequest(method, url string) *MyReq { return &MyReq{} }\n"
                "func RealSend(c *http.Client, r *http.Request) { c.Do(r) }\n\n"
                "func CallLocal() *MyReq {\n"
                '    return NewRequest("GET", "https://local.example.com")\n'
                "}\n"
            )
        },
    )
    local_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".CallLocal")
    ]
    assert local_edges == []


def test_go_newrequest_import_alias_and_cross_function(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "builder.go": (
                'package svc\n\nimport (\n    "context"\n    myhttp "net/http"\n)\n\n'
                "func BuildReq(ctx context.Context) (*myhttp.Request, error) {\n"
                '    return myhttp.NewRequestWithContext(ctx, "POST", '
                '"https://alias.example.com/submit", nil)\n'
                "}\n\n"
                "func BuildAndPass() error {\n"
                '    req, _ := myhttp.NewRequest("GET", "https://passed.example.com/items", nil)\n'
                "    return SendRoundTrip(req)\n"
                "}\n"
            ),
            "sender.go": (
                'package svc\n\nimport (\n    "context"\n    "net/http"\n)\n\n'
                "func SendBuilt(ctx context.Context, c *http.Client) error {\n"
                "    req, err := BuildReq(ctx)\n"
                "    if err != nil {\n        return err\n    }\n"
                "    _, err = c.Do(req)\n"
                "    return err\n"
                "}\n\n"
                "func SendRoundTrip(r *http.Request) error {\n"
                "    _, err := http.DefaultTransport.RoundTrip(r)\n"
                "    return err\n"
                "}\n"
            ),
        },
    )
    http_edges = [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]
    build_req_targets = {e["target"] for e in http_edges if e["source"].endswith(".BuildReq")}
    build_pass_targets = {e["target"] for e in http_edges if e["source"].endswith(".BuildAndPass")}
    assert "ext:host:alias.example.com" in build_req_targets
    assert "ext:host:passed.example.com" in build_pass_targets


def test_go_newrequest_host_literal_or_const_only_no_guessing(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "dyn.go": (
                'package svc\n\nimport "net/http"\n\n'
                'const knownHost = "https://const.example.com"\n'
                'const otherDoc = "https://other.example.com/docs"\n\n'
                "func SendConst(c *http.Client) {\n"
                '    req, _ := http.NewRequest("GET", knownHost+"/api", nil)\n'
                "    c.Do(req)\n"
                "}\n\n"
                "func SendDynamic(c *http.Client, targetURL string) {\n"
                '    req, _ := http.NewRequest("GET", targetURL, nil)\n'
                "    c.Do(req)\n"
                "}\n"
            )
        },
    )
    http_edges = [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]
    const_targets = {e["target"] for e in http_edges if e["source"].endswith(".SendConst")}
    dyn_targets = {e["target"] for e in http_edges if e["source"].endswith(".SendDynamic")}
    assert const_targets == {"ext:host:const.example.com"}
    assert dyn_targets == {"ext:http"}


def test_go_newrequest_single_client_file_does_not_guess_host(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "single.go": (
                'package svc\n\nimport "net/http"\n\n'
                'const guideURL = "https://docs.example.com/guide"\n\n'
                "func SendDynamicOnly(c *http.Client, targetURL string) {\n"
                '    req, _ := http.NewRequest("GET", targetURL, nil)\n'
                "    c.Do(req)\n"
                "}\n"
            )
        },
    )
    http_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".SendDynamicOnly")
    ]
    assert [e["target"] for e in http_edges] == ["ext:http"]


def test_go_newrequest_in_test_file_not_counted_even_with_include_tests(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")
    (repo / "client_test.go").write_text(
        'package svc\n\nimport "net/http"\n\n'
        "func TestExternal(c *http.Client) {\n"
        '    req, _ := http.NewRequest("GET", "https://test.example.com/x", nil)\n'
        "    c.Do(req)\n"
        "}\n",
        encoding="utf-8",
    )
    cache_dir = tmp_path / "cache"
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    index_db = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir).index_db
    with IndexStore(index_db, read_only=True) as store:
        graph = build_graph(store, repo, include_tests=True)
    test_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".TestExternal")
    ]
    assert test_edges == []


def test_go_newrequest_sent_via_http_doer_interface(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "doer.go": (
                'package svc\n\nimport "net/http"\n\n'
                "type httpDoer interface {\n"
                "    Do(req *http.Request) (*http.Response, error)\n"
                "}\n\n"
                "type Client struct{ hc httpDoer }\n\n"
                "func (c *Client) Fetch() error {\n"
                '    req, err := http.NewRequest("GET", "https://doer.example.com/v1", nil)\n'
                "    if err != nil {\n        return err\n    }\n"
                "    _, err = c.hc.Do(req)\n"
                "    return err\n"
                "}\n"
            )
        },
    )
    http_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".Fetch")
    ]
    assert [e["target"] for e in http_edges] == ["ext:host:doer.example.com"]


def test_go_newrequest_same_line_do_not_dropped(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "sameline.go": (
                'package svc\n\nimport "net/http"\n\n'
                "func SameLine(c *http.Client) {\n"
                '    req, _ := http.NewRequest("GET", "https://sameline.example.com/v1", nil);'
                " c.Do(req)\n"
                "}\n"
            )
        },
    )
    http_edges = [
        e
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].endswith(".SameLine")
    ]
    assert [e["target"] for e in http_edges] == ["ext:host:sameline.example.com"]


def test_go_newrequest_same_func_does_not_match_prior_or_param_send(tmp_path: Path) -> None:
    graph = _index_and_build_go(
        tmp_path,
        {
            "falsepos.go": (
                'package svc\n\nimport "net/http"\n\n'
                "func SendRoundTrip(r *http.Request) error {\n"
                "    _, err := http.DefaultTransport.RoundTrip(r)\n"
                "    return err\n"
                "}\n\n"
                "func OtherReq() *http.Request { return nil }\n\n"
                "func SendIncomingThenServeHTTP(\n"
                "    c *http.Client, incoming *http.Request,"
                " h http.Handler, w http.ResponseWriter,\n"
                ") {\n"
                "    c.Do(incoming)\n"
                '    req, _ := http.NewRequest("GET", "/internal", nil)\n'
                "    h.ServeHTTP(w, req)\n"
                "}\n\n"
                "func UnusedNewRequestWithHelperSend(incoming *http.Request) {\n"
                '    _, _ = http.NewRequest("GET", "https://unused-helper.example.com/x", nil)\n'
                "    _ = SendRoundTrip(incoming)\n"
                "    other := OtherReq()\n"
                "    _ = SendRoundTrip(other)\n"
                "    _ = SendRoundTrip(OtherReq())\n"
                "}\n"
            )
        },
    )
    http_edges = [e for e in graph.get("edges", []) if e.get("kind") == "http_request"]
    serve_edges = [
        (e["line"], e["target"])
        for e in http_edges
        if e["source"].endswith(".SendIncomingThenServeHTTP")
    ]
    unused_targets = {
        e["target"] for e in http_edges if e["source"].endswith(".UnusedNewRequestWithHelperSend")
    }
    assert serve_edges == [(15, "ext:http")]
    assert unused_targets == set()


def test_go_newrequest_reads_a_url_variable_that_is_set_once(tmp_path: Path) -> None:
    head = "func {name}(c *http.Client, id string) {{\n"
    send = '    req, _ := http.NewRequest("GET", u, nil)\n    c.Do(req)\n}\n\n'
    bodies = {
        "Once": '    u := "https://api.once.io/v1?id=" + id\n',
        "Twice": '    u := "https://a.twice.io/v1"\n    if id == "" {\n'
        '        u = "https://b.twice.io/v1"\n    }\n',
        "HostFromId": '    u := "https://api." + id\n',
        "Other": '    ref := "https://ref.other.io/x"\n    u := id + ref\n',
        "Local": '    u := "http://localhost:80/x" + id\n',
    }
    code = 'package svc\n\nimport "net/http"\n\n' + "".join(
        head.format(name=n) + b + send for n, b in bodies.items()
    )
    graph = _index_and_build_go(tmp_path, {"urls.go": code})
    got = {
        e["source"].rsplit(".", 1)[-1]: e["target"]
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request"
    }
    assert got == {
        "Once": "ext:host:api.once.io",
        "Twice": "ext:http",
        "HostFromId": "ext:http",
        "Other": "ext:http",
        "Local": "ext:http",
    }


def test_go_newrequest_returned_straight_into_do_keeps_builder_host(tmp_path: Path) -> None:
    # Go sends the request that buildB returns: c.Do(buildB()) is the same send as
    # req := buildB(); c.Do(req), so the builder's literal host must be recorded.
    graph = _index_and_build_go(
        tmp_path,
        {
            "ret.go": (
                'package svc\n\nimport "net/http"\n\n'
                "func buildB() *http.Request {\n"
                '    req, _ := http.NewRequest("GET", "https://api.retinline.example.com/b", nil)\n'
                "    return req\n"
                "}\n\n"
                "func SendInline(c *http.Client) {\n"
                "    c.Do(buildB())\n"
                "}\n\n"
                "func buildUnsent() *http.Request {\n"
                '    req, _ := http.NewRequest("GET", "https://api.unsent.example.com/u", nil)\n'
                "    return req\n"
                "}\n\n"
                "func SendOther(c *http.Client) {\n"
                "    _ = buildUnsent()\n"
                "    c.Do(buildB())\n"
                "}\n"
            )
        },
    )
    targets = {
        e["source"].rsplit(".", 1)[-1]: e["target"]
        for e in graph.get("edges", [])
        if e.get("kind") == "http_request" and e["source"].rsplit(".", 1)[-1].startswith("build")
    }
    assert targets == {"buildB": "ext:host:api.retinline.example.com"}
