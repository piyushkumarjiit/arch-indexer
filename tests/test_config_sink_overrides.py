"""Behavioral tests for .arch-indexer.toml [external_sinks] and [sidecars] overrides."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arch_indexer.core.config_wiring import resolve_config_wired_sinks
from arch_indexer.core.rule_engine import load_rule_overrides
from arch_indexer.core.store import IndexStore
from arch_indexer.graph import build_graph
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.infra_scanner import InfraScanner


def _build_repo_graph(
    tmp_path: Path,
    name: str,
    files: dict[str, tuple[str, str]],
    syms: list[tuple[str, str, str, int, int]],
    urefs: list[tuple[str, int, str]],
    toml_text: str,
) -> dict:
    repo = tmp_path / name
    repo.mkdir()
    (repo / ".arch-indexer.toml").write_text(toml_text, encoding="utf-8")
    scanner = InfraScanner()
    frows, infra_paths = [], []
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
                "module": "app",
                "ecosystem": "maven" if lang == "java" else None,
            }
        )
        if lang == "infra":
            infra_paths.append(p)
    infra_rows = []
    if infra_paths:
        res = scanner.index_unit_tier2(
            IndexUnit(
                unit_id="infra:root",
                name="root",
                language="infra",
                root_dir=repo,
                files=infra_paths,
            )
        )
        infra_rows = [
            {
                "file_path": art["file_path"],
                "line": art["line"],
                "kind": art["kind"],
                "summary_json": art["summary_json"]
                if isinstance(art["summary_json"], str)
                else json.dumps(art["summary_json"]),
            }
            for art in res.infra_artifacts
        ]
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
    ur_rows = [
        {
            "file_path": fp,
            "line": ln,
            "raw_symbol": raw,
            "language": "java" if fp.endswith(".java") else "python",
            "ref_kind": "call",
        }
        for fp, ln, raw in urefs
    ]
    with IndexStore(tmp_path / f"{name}.db") as store:
        store.insert_files(frows)
        store.insert_symbols(srows)
        if infra_rows:
            store.insert_infra_artifacts(infra_rows)
        store.insert_unresolved_refs(ur_rows)
        return build_graph(store, repo)


def test_external_sink_config_key_override_to_sidecar_e2e(tmp_path: Path) -> None:
    files = {
        "src/BillingClient.java": (
            "java",
            "class BillingClient {\n"
            '  @Value("${acme.billing.url}")\n'
            "  private String url;\n"
            '  void charge() { restTemplate.postForObject(url + "/charge", null, String.class); }\n'
            "}\n",
        ),
    }
    syms = [
        ("com.acme.BillingClient", "class", "src/BillingClient.java", 1, 5),
        ("com.acme.BillingClient.charge", "method", "src/BillingClient.java", 4, 4),
    ]
    urefs = [("src/BillingClient.java", 4, "java.net.http.HttpClient.send")]
    toml = '[external_sinks.billing]\ntarget = "svc:billing-api"\nconfig_key = "acme.billing.url"\n'
    graph = _build_repo_graph(tmp_path, "billing_repo", files, syms, urefs, toml)
    edges = [e for e in graph["edges"] if e["target"] == "svc:billing-api"]
    assert len(edges) == 1
    assert edges[0]["confidence"] == "config"
    assert not any(e["target"] == "ext:http" for e in graph["edges"])
    assert any(sc["id"] == "svc:billing-api" for sc in graph["sidecars"])


def test_external_sink_symbol_override_for_db_managed_client_e2e(tmp_path: Path) -> None:
    files = {
        "src/OtdsRestClient.java": (
            "java",
            "class OtdsRestClient {\n"
            "  void authenticate(OtdsConnection conn) {\n"
            '    httpClient.post(conn.getBaseUrl() + "/oauth/token");\n'
            "  }\n"
            "}\n",
        ),
    }
    syms = [
        ("com.acme.OtdsRestClient", "class", "src/OtdsRestClient.java", 1, 5),
        ("com.acme.OtdsRestClient.authenticate", "method", "src/OtdsRestClient.java", 2, 4),
    ]
    urefs = [("src/OtdsRestClient.java", 3, "java.net.http.HttpClient.send")]
    toml = (
        "[external_sinks.otds]\n"
        'target = "ext:cfg:acme.otds"\n'
        'label = "OTDS Identity"\n'
        'symbol = "*OtdsRestClient*"\n'
    )
    graph = _build_repo_graph(tmp_path, "otds_repo", files, syms, urefs, toml)
    edges = [e for e in graph["edges"] if e["target"] == "ext:cfg:acme.otds"]
    assert len(edges) == 1
    assert edges[0]["confidence"] == "config"
    assert not any(e["target"] == "ext:http" for e in graph["edges"])


def test_sidecar_override_precedes_heuristic_inference(tmp_path: Path) -> None:
    repo = tmp_path / "whisper_repo"
    repo.mkdir()
    client = repo / "voice.py"
    client.write_text(
        "import os, requests\n"
        'ENDPOINT = os.getenv("VOICE_SIDECAR_ENDPOINT")\n'
        "def transcribe():\n"
        "    return requests.post(ENDPOINT)\n",
        encoding="utf-8",
    )
    cands = [
        {
            "source_fqname": "voice.transcribe",
            "target": "ext:http",
            "token": "requests.post",
            "boundary_kind": "http_api",
            "file": "voice.py",
            "line": 4,
        }
    ]
    syms = {
        "voice.py": [
            {"fqname": "voice.transcribe", "kind": "function", "start_line": 3, "end_line": 4}
        ]
    }
    sidecars_by_host: dict[str, dict] = {}
    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        cands,
        syms,
        [],
        repo=repo,
        sidecars_by_host=sidecars_by_host,
        overrides={
            "sidecars": {
                "whisper": {"env_var": "VOICE_SIDECAR_ENDPOINT"},
            }
        },
    )
    assert remaining == []
    assert len(sidecar_edges) == 1
    assert sidecar_edges[0]["target"] == "svc:whisper"
    assert sidecar_edges[0]["confidence"] == "config"


@pytest.mark.parametrize(
    "toml_text",
    [
        'external_sinks = "not-a-table"\n',
        'sidecars = ["not-a-table"]\n',
        '[external_sinks.bad]\nconfig_key = "a.b"\n',
        '[external_sinks.bad]\ntarget = "invalid-prefix"\nconfig_key = "a.b"\n',
        '[external_sinks.bad]\ntarget = "svc:ok"\n',
        '[external_sinks.bad]\ntarget = "svc:ok"\nconfig_key = "a.b"\nunknown_key = 1\n',
        '[sidecars.bad]\ntarget = "ext:not-a-sidecar"\nhost = "foo"\n',
        '[sidecars.bad]\nservice = "alpha"\ntarget = "svc:beta"\nhost = "foo"\n',
        '[sidecars]\n"foo.internal" = "ext:bad"\n',
    ],
)
def test_invalid_toml_override_schema_raises_value_error(tmp_path: Path, toml_text: str) -> None:
    repo = tmp_path / "bad_repo"
    repo.mkdir()
    (repo / ".arch-indexer.toml").write_text(toml_text, encoding="utf-8")
    with pytest.raises(ValueError):
        load_rule_overrides(repo)


def test_sidecar_host_override_beats_infra_host_split_e2e(tmp_path: Path) -> None:
    files = {
        "src/BillingClient.java": (
            "java",
            "class BillingClient {\n"
            '  @Value("${acme.billing.url}")\n'
            "  private String url;\n"
            '  void charge() { restTemplate.postForObject(url + "/charge", null, String.class); }\n'
            "}\n",
        ),
        "src/InlineClient.java": (
            "java",
            "class InlineClient {\n"
            "  void ping() { restTemplate.getForObject("
            '"https://inline.internal/health", String.class); }\n'
            "}\n",
        ),
        "application.yml": (
            "infra",
            "acme:\n  billing:\n    url: https://billing.internal\n",
        ),
    }
    syms = [
        ("com.acme.BillingClient", "class", "src/BillingClient.java", 1, 5),
        ("com.acme.BillingClient.charge", "method", "src/BillingClient.java", 4, 4),
        ("com.acme.InlineClient", "class", "src/InlineClient.java", 1, 3),
        ("com.acme.InlineClient.ping", "method", "src/InlineClient.java", 2, 2),
    ]
    urefs = [
        ("src/BillingClient.java", 4, "java.net.http.HttpClient.send"),
        ("src/InlineClient.java", 2, "java.net.http.HttpClient.send"),
    ]
    toml = (
        '[sidecars.billing]\nhost = "billing.internal"\n'
        '[sidecars.inline]\nhost = "inline.internal"\n'
    )
    graph = _build_repo_graph(tmp_path, "host_override_repo", files, syms, urefs, toml)
    assert any(
        e["source"] == "sym:com.acme.BillingClient.charge"
        and e["target"] == "svc:billing"
        and e["confidence"] == "config"
        for e in graph["edges"]
    )
    assert any(
        e["source"] == "sym:com.acme.InlineClient.ping"
        and e["target"] == "svc:inline"
        and e["confidence"] == "config"
        for e in graph["edges"]
    )
    unlinked_ids = {s["id"] for s in graph["unlinked_external_sinks"]}
    assert "ext:host:billing.internal" not in unlinked_ids
    assert "ext:host:inline.internal" not in unlinked_ids
    assert "ext:http" not in unlinked_ids


def test_custom_ext_target_override_prunes_ext_http_e2e(tmp_path: Path) -> None:
    files = {
        "src/OtdsRestClient.java": (
            "java",
            "class OtdsRestClient {\n"
            "  void authenticate(OtdsConnection conn) {\n"
            '    httpClient.post(conn.getBaseUrl() + "/oauth/token");\n'
            "  }\n"
            "}\n",
        ),
    }
    syms = [
        ("com.acme.OtdsRestClient", "class", "src/OtdsRestClient.java", 1, 5),
        ("com.acme.OtdsRestClient.authenticate", "method", "src/OtdsRestClient.java", 2, 4),
    ]
    urefs = [("src/OtdsRestClient.java", 3, "java.net.http.HttpClient.send")]
    toml = (
        "[external_sinks.otds]\n"
        'target = "ext:otds"\n'
        'label = "OTDS Identity"\n'
        'symbol = "*OtdsRestClient*"\n'
    )
    graph = _build_repo_graph(tmp_path, "custom_ext_repo", files, syms, urefs, toml)
    edges = [e for e in graph["edges"] if e["target"] == "ext:otds"]
    assert len(edges) == 1
    assert edges[0]["confidence"] == "config"
    assert "ext:http" not in {s["id"] for s in graph["unlinked_external_sinks"]}


def test_override_matches_spring_value_env_var_and_secret_cfg_prop_e2e(tmp_path: Path) -> None:
    files = {
        "src/VoiceClient.java": (
            "java",
            "class VoiceClient {\n"
            '  @Value("${VOICE_SIDECAR}")\n'
            "  private String endpoint;\n"
            '  void call() { restTemplate.getForObject(endpoint + "/health", String.class); }\n'
            "}\n",
        ),
        "src/BillingProps.java": (
            "java",
            '@ConfigurationProperties(prefix = "acme.billing")\n'
            "class BillingProps {\n"
            "  private String apiKey;\n"
            "  public String getApiKey() { return apiKey; }\n"
            "}\n",
        ),
        "src/SecretClient.java": (
            "java",
            "class SecretClient {\n"
            "  private BillingProps props;\n"
            "  void send() { restTemplate.getForObject(props.getApiKey(), String.class); }\n"
            "}\n",
        ),
        "application.yml": (
            "infra",
            'acme:\n  billing:\n    api-key: ""\n',
        ),
    }
    syms = [
        ("com.acme.VoiceClient", "class", "src/VoiceClient.java", 1, 5),
        ("com.acme.VoiceClient.call", "method", "src/VoiceClient.java", 4, 4),
        ("com.acme.BillingProps", "class", "src/BillingProps.java", 2, 5),
        ("com.acme.SecretClient", "class", "src/SecretClient.java", 1, 4),
        ("com.acme.SecretClient.send", "method", "src/SecretClient.java", 3, 3),
    ]
    urefs = [
        ("src/VoiceClient.java", 4, "java.net.http.HttpClient.send"),
        ("src/SecretClient.java", 3, "java.net.http.HttpClient.send"),
    ]
    toml = (
        '[sidecars.voice]\nenv_var = "VOICE_SIDECAR"\n'
        '[external_sinks.billing]\ntarget = "svc:billing"\nconfig_key = "acme.billing.api-key"\n'
    )
    graph = _build_repo_graph(tmp_path, "env_secret_repo", files, syms, urefs, toml)
    assert any(
        e["source"] == "sym:com.acme.VoiceClient.call"
        and e["target"] == "svc:voice"
        and e["confidence"] == "config"
        for e in graph["edges"]
    )
    assert any(
        e["source"] == "sym:com.acme.SecretClient.send"
        and e["target"] == "svc:billing"
        and e["confidence"] == "config"
        for e in graph["edges"]
    )
