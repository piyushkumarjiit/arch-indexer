import json
from pathlib import Path

from arch_indexer.core.source_scope import is_test_path
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph


def _build(tmp_path: Path, files, syms, *, facts=(), refs=(), urefs=(), bindings=()) -> dict:
    repo = tmp_path / "repo"
    repo.mkdir()
    eco = {"python": "pypi", "java": "maven", "typescript": "npm"}
    frows = []
    for rel, (lang, text) in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        frows.append(
            {
                "path": rel,
                "language": lang,
                "sha256": rel,
                "tier": "tree-sitter",
                "line_count": len(text.splitlines()),
                "module": "m",
                "ecosystem": eco[lang],
            }
        )
    srows = [
        {
            "fqname": fq,
            "name": fq.rsplit(".", 1)[-1],
            "kind": k,
            "file_path": fp,
            "start_line": s,
            "end_line": e,
            "body_sha256": fq,
        }
        for fq, k, fp, s, e in syms
    ]
    with IndexStore(tmp_path / "idx.db") as store:
        store.insert_files(frows)
        store.insert_symbols(srows)
        if facts:
            store.insert_facts(list(facts))
        if refs:
            store.insert_references(list(refs))
        if urefs:
            store.insert_unresolved_refs(
                [
                    {
                        "file_path": fp,
                        "line": ln,
                        "raw_symbol": r,
                        "language": lg,
                        "ref_kind": "call",
                    }
                    for fp, ln, r, lg in urefs
                ]
            )
        if bindings:
            store.insert_infra_artifacts(
                [
                    {
                        "kind": "config_binding",
                        "file_path": "app.properties",
                        "line": 1,
                        "summary_json": json.dumps(
                            {"type": "config_binding", "key": k, "url_host": h}
                        ),
                    }
                    for k, h in bindings
                ]
            )
        return build_graph(store, repo)


def _http(tmp_path: Path, files, syms, urefs, **kw) -> set[tuple[str, str]]:
    g = _build(tmp_path, files, syms, urefs=urefs, **kw)
    return {(e["source"], e["target"]) for e in g["edges"] if e["kind"] == "http_request"}


def test_python_multi_function_host_scoping(tmp_path: Path) -> None:
    src = 'SVC_A_URL = "https://svc-a.internal"\ndef fn_a(): return httpx.get(SVC_A_URL)\ndef fn_b(url): return httpx.get(url)\n'  # noqa: E501
    fact = {
        "file_path": "a.py",
        "line": 1,
        "col": 1,
        "kind": "literal_const",
        "name_text": "SVC_A_URL",
        "args_json": json.dumps({"value": "https://svc-a.internal"}),
    }
    pairs = _http(
        tmp_path,
        {"a.py": ("python", src)},
        [("a.fn_a", "function", "a.py", 2, 2), ("a.fn_b", "function", "a.py", 3, 3)],
        [("a.py", 2, "httpx.get", "python"), ("a.py", 3, "httpx.get", "python")],
        facts=[fact],
    )  # noqa: E501
    assert ("sym:a.fn_a", "ext:host:svc-a.internal") in pairs
    assert ("sym:a.fn_b", "ext:http") in pairs
    assert ("sym:a.fn_b", "ext:host:svc-a.internal") not in pairs


def test_java_single_client_value_field(tmp_path: Path) -> None:
    src = 'class Client {\n  @Value("${svc.url}")\n  private String url;\n  void call() { http.send(); }\n}\n'  # noqa: E501
    pairs = _http(
        tmp_path,
        {"Client.java": ("java", src)},
        [("Client", "class", "Client.java", 1, 5), ("Client.call", "method", "Client.java", 4, 4)],
        [("Client.java", 4, "java.net.http.HttpClient.send", "java")],
        bindings=[("svc.url", "svc.internal")],
    )  # noqa: E501
    assert ("sym:Client.call", "ext:host:svc.internal") in pairs


def test_java_record_accessor_call_edge(tmp_path: Path) -> None:
    src = "record Config(String endpoint) {}\nclass Caller { String f(Config c) { return c.endpoint(); } }\n"  # noqa: E501
    g = _build(
        tmp_path,
        {"R.java": ("java", src)},
        [
            ("Config", "class", "R.java", 1, 1),
            ("Config.endpoint", "variable", "R.java", 1, 1),
            ("Caller", "class", "R.java", 2, 2),
            ("Caller.f", "method", "R.java", 2, 2),
        ],
        refs=[
            {
                "file_path": "R.java",
                "line": 2,
                "col": 45,
                "symbol_fqname": "Config.endpoint",
                "ref_kind": "call",
            }
        ],
    )  # noqa: E501
    assert ("sym:Caller.f", "sym:Config.endpoint") in {
        (e["source"], e["target"]) for e in g["edges"] if e["kind"] == "calls"
    }  # noqa: E501


def test_is_test_path_maven_it() -> None:
    assert is_test_path("mod/src/it/java/com/acme/FooIT.java") and is_test_path(
        "mod/src/it/java/com/acme/Helper.java"
    )  # noqa: E501
    assert is_test_path("mod/src/main/java/com/acme/it/Item.java") is False


def test_ts_export_const_and_py_typed_env_binding(tmp_path: Path) -> None:
    ts = "export const API: string = process.env.API_URL;\nfunction fetchUsers() { return fetch(API); }\nfunction healthCheck(url: string) { return fetch(url); }\n"  # noqa: E501
    py = 'SVC: str = os.environ["SVC_URL"]\ndef call_svc(): return httpx.get(SVC)\ndef other(url): return httpx.get(url)\n'  # noqa: E501
    pairs = _http(
        tmp_path,
        {"c.ts": ("typescript", ts), "c.py": ("python", py)},
        [
            ("c.fetchUsers", "function", "c.ts", 2, 2),
            ("c.healthCheck", "function", "c.ts", 3, 3),
            ("c.call_svc", "function", "c.py", 2, 2),
            ("c.other", "function", "c.py", 3, 3),
        ],
        [
            ("c.ts", 2, "fetch", "typescript"),
            ("c.ts", 3, "fetch", "typescript"),
            ("c.py", 2, "httpx.get", "python"),
            ("c.py", 3, "httpx.get", "python"),
        ],
        bindings=[("API_URL", "api.internal"), ("SVC_URL", "svc.internal")],
    )  # noqa: E501
    assert {
        ("sym:c.fetchUsers", "ext:host:api.internal"),
        ("sym:c.healthCheck", "ext:http"),
        ("sym:c.call_svc", "ext:host:svc.internal"),
        ("sym:c.other", "ext:http"),
    } <= pairs  # noqa: E501


def test_java_single_client_with_nested_dto(tmp_path: Path) -> None:
    src = 'class SvcClient {\n  @Value("${svc.url}")\n  private String url;\n  static class ItemDto {}\n  void a() { http.send(); }\n  void b() { http.send(); }\n}\n'  # noqa: E501
    pairs = _http(
        tmp_path,
        {"SvcClient.java": ("java", src)},
        [
            ("SvcClient", "class", "SvcClient.java", 1, 7),
            ("SvcClient.ItemDto", "class", "SvcClient.java", 4, 4),
            ("SvcClient.a", "method", "SvcClient.java", 5, 5),
            ("SvcClient.b", "method", "SvcClient.java", 6, 6),
        ],
        [
            ("SvcClient.java", 5, "java.net.http.HttpClient.send", "java"),
            ("SvcClient.java", 6, "java.net.http.HttpClient.send", "java"),
        ],
        bindings=[("svc.url", "svc.internal")],
    )  # noqa: E501
    assert {
        ("sym:SvcClient.a", "ext:host:svc.internal"),
        ("sym:SvcClient.b", "ext:host:svc.internal"),
    } <= pairs  # noqa: E501


def test_python_kwarg_env_does_not_leak_to_sibling(tmp_path: Path) -> None:
    src = 'def make_client(): return httpx.Client(base_url=os.environ["SVC_URL"]).get("/")\ndef post(base_url, payload): return httpx.post(base_url, json=payload)\n'  # noqa: E501
    pairs = _http(
        tmp_path,
        {"k.py": ("python", src)},
        [("k.make_client", "function", "k.py", 1, 1), ("k.post", "function", "k.py", 2, 2)],
        [("k.py", 1, "httpx.get", "python"), ("k.py", 2, "httpx.post", "python")],
        bindings=[("SVC_URL", "svc.internal")],
    )  # noqa: E501
    assert ("sym:k.make_client", "ext:host:svc.internal") in pairs
    assert ("sym:k.post", "ext:http") in pairs
    assert ("sym:k.post", "ext:host:svc.internal") not in pairs


def test_java_value_inline_and_stacked_annotations_multi_class(tmp_path: Path) -> None:
    src = 'class ClassA {\n  @Value("${svc.url}") @Nullable private String svcUrl;\n  private final RestTemplate rest;\n  ClassA(@Value("${svc.url}") @NonNull String svcUrl,\n    RestTemplate rest) {}\n  void callA() { http.send(svcUrl); }\n  void ping() { http.send(rest); }\n}\nclass ClassB {\n  void callB(RestTemplate rest) { http.send(rest); }\n}\n'  # noqa: E501
    pairs = _http(
        tmp_path,
        {"Multi.java": ("java", src)},
        [
            ("ClassA", "class", "Multi.java", 1, 8),
            ("ClassA.callA", "method", "Multi.java", 6, 6),
            ("ClassA.ping", "method", "Multi.java", 7, 7),
            ("ClassB", "class", "Multi.java", 9, 11),
            ("ClassB.callB", "method", "Multi.java", 10, 10),
        ],
        [
            ("Multi.java", 6, "java.net.http.HttpClient.send", "java"),
            ("Multi.java", 7, "java.net.http.HttpClient.send", "java"),
            ("Multi.java", 10, "java.net.http.HttpClient.send", "java"),
        ],
        bindings=[("svc.url", "svc.internal")],
    )  # noqa: E501
    assert ("sym:ClassA.callA", "ext:host:svc.internal") in pairs
    assert ("sym:ClassA.ping", "ext:http") in pairs
    assert ("sym:ClassA.ping", "ext:host:svc.internal") not in pairs
    assert ("sym:ClassB.callB", "ext:http") in pairs
    assert ("sym:ClassB.callB", "ext:host:svc.internal") not in pairs


def test_java_config_properties_no_generic_url_leak(tmp_path: Path) -> None:
    src = '@ConfigurationProperties(prefix = "svc")\nclass SvcProps { String url; }\nclass Other {\n  void call(String url) { http.send(url); }\n  void ping() {}\n}\n'  # noqa: E501
    pairs = _http(
        tmp_path,
        {"Props.java": ("java", src)},
        [
            ("SvcProps", "class", "Props.java", 1, 2),
            ("Other", "class", "Props.java", 3, 6),
            ("Other.call", "method", "Props.java", 4, 4),
            ("Other.ping", "method", "Props.java", 5, 5),
        ],
        [("Props.java", 4, "java.net.http.HttpClient.send", "java")],
        bindings=[("svc.url", "svc.internal")],
    )  # noqa: E501
    assert ("sym:Other.call", "ext:http") in pairs
    assert ("sym:Other.call", "ext:host:svc.internal") not in pairs
