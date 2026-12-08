"""Tests for bare sidecar hostnames in compose and Python BaseSettings config wiring."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.core.config_wiring import resolve_config_wired_sinks
from arch_indexer.indexer import run_index


def _infra_service(name: str, env: dict[str, str]) -> dict[str, object]:
    return {
        "file_path": "docker-compose.prod.yml",
        "line": 10,
        "summary_json": json.dumps({"type": "service", "name": name, "environment": env}),
    }


def _sidecar(name: str) -> dict:
    return {
        "id": f"svc:{name}",
        "name": name,
        "image": f"{name}:latest",
        "source": {"path": "docker-compose.prod.yml", "line": 50},
        "bound_by": [],
    }


def _py_sym(name: str, fqname: str, kind: str, start_line: int, end_line: int) -> dict[str, object]:
    return {
        "name": name,
        "fqname": fqname,
        "kind": kind,
        "start_line": start_line,
        "end_line": end_line,
    }


def _http_cand(sfq: str, file_path: str, line: int) -> dict[str, object]:
    return {
        "source_fqname": sfq,
        "target": "ext:http",
        "kind": "http_api",
        "file": file_path,
        "line": line,
    }


def test_bare_compose_hostname_and_base_settings_property(tmp_path: Path) -> None:
    (tmp_path / "pipeline" / "utils").mkdir(parents=True)
    (tmp_path / "api").mkdir(parents=True)

    (tmp_path / "pipeline" / "utils" / "config.py").write_text(
        "\n".join(
            [
                "from pydantic import Field",
                "from pydantic_settings import BaseSettings",
                "",
                "class PlatformSettings(BaseSettings):",
                "    QDRANT_HOST: str | None = Field(default=None)",
                "    QDRANT_PORT: int = Field(default=6333)",
                "",
                "    @property",
                "    def QDRANT_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:{self.QDRANT_PORT}"',
                "",
                "settings = PlatformSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "api" / "main.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from pipeline.utils.config import settings",
                "",
                "def readyz():",
                '    return httpx.get(f"{settings.QDRANT_URL}/readyz", timeout=2.0)',
                "",
                "def external_webhook():",
                '    return httpx.post("https://example.invalid/hook")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "pipeline/utils/config.py": [
            _py_sym("PlatformSettings", "pipeline.utils.config.PlatformSettings", "class", 4, 10),
            _py_sym(
                "QDRANT_URL",
                "pipeline.utils.config.PlatformSettings.QDRANT_URL",
                "method",
                9,
                10,
            ),
        ],
        "api/main.py": [
            _py_sym("readyz", "api.main.readyz", "function", 4, 5),
            _py_sym("external_webhook", "api.main.external_webhook", "function", 7, 8),
        ],
    }
    candidates = [
        _http_cand("api.main.readyz", "api/main.py", 5),
        _http_cand("api.main.external_webhook", "api/main.py", 8),
    ]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [
        _infra_service(
            "api",
            {
                "QDRANT_HOST": "qdrant",
                "QDRANT_PORT": "6333",
                "QDRANT_API_KEY": "secret_value",
                "UNKNOWN_HOST": "not_a_sidecar",
            },
        )
    ]

    remaining, sidecar_edges, new_boundaries = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert len(sidecar_edges) == 1
    assert sidecar_edges[0]["source_fqname"] == "api.main.readyz"
    assert sidecar_edges[0]["target"] == "svc:qdrant"
    assert sidecar_edges[0]["confidence"] == "config"
    assert len(remaining) == 1
    assert remaining[0]["source_fqname"] == "api.main.external_webhook"
    assert remaining[0]["target"] == "ext:http"
    assert not new_boundaries
    assert {"path": "api/main.py", "line": 5} in sidecars["qdrant"]["bound_by"]


def test_python_settings_attribute_alias_and_one_hop_helper(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "class AppSettings:",
                "    QDRANT_HOST: str | None = Field(default=None)",
                "",
                "    @property",
                "    def QDRANT_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "cfg = AppSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "store.py").write_text(
        "\n".join(
            [
                "from config import cfg",
                "",
                "class EntityStore:",
                "    def __init__(self):",
                "        self.qdrant_base_url = cfg.QDRANT_URL",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "\n".join(
            [
                "import httpx",
                "",
                "def query_store(store):",
                '    return httpx.post(f"{store.qdrant_base_url}/collections/cip/points")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "ensure.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import cfg",
                "",
                "def _setup_collection(qdrant_base_url: str, name: str):",
                '    return httpx.put(f"{qdrant_base_url}/collections/{name}")',
                "",
                "def ensure_all():",
                "    base_url = cfg.QDRANT_URL",
                '    return _setup_collection(base_url, "cip")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("AppSettings", "config.AppSettings", "class", 1, 6),
            _py_sym("QDRANT_URL", "config.AppSettings.QDRANT_URL", "method", 5, 6),
        ],
        "store.py": [
            _py_sym("EntityStore", "store.EntityStore", "class", 3, 5),
            _py_sym("__init__", "store.EntityStore.__init__", "method", 4, 5),
        ],
        "api.py": [
            _py_sym("query_store", "api.query_store", "function", 3, 4),
        ],
        "ensure.py": [
            _py_sym("_setup_collection", "ensure._setup_collection", "function", 4, 5),
            _py_sym("ensure_all", "ensure.ensure_all", "function", 7, 9),
        ],
    }
    facts = [
        {
            "file_path": "ensure.py",
            "line": 9,
            "kind": "call",
            "name_text": "_setup_collection",
        }
    ]
    candidates = [
        _http_cand("api.query_store", "api.py", 4),
        _http_cand("ensure._setup_collection", "ensure.py", 5),
    ]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("worker", {"QDRANT_HOST": "${QDRANT_HOST:-qdrant}"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
        facts=facts,
    )

    assert remaining == []
    assert {(e["source_fqname"], e["target"], e["confidence"]) for e in sidecar_edges} == {
        ("api.query_store", "svc:qdrant", "config"),
        ("ensure._setup_collection", "svc:qdrant", "config"),
    }


def test_bare_host_not_in_sidecars_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class MySettings(BaseSettings):",
                "    PARTNER_HOST: str = 'partner-api'",
                "",
                "settings = MySettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from settings import settings",
                "",
                "def ping():",
                '    return httpx.get(f"https://{settings.PARTNER_HOST}/ping")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "settings.py": [_py_sym("MySettings", "settings.MySettings", "class", 3, 4)],
        "client.py": [_py_sym("ping", "client.ping", "function", 4, 5)],
    }
    candidates = [_http_cand("client.ping", "client.py", 5)]
    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        [_infra_service("app", {"PARTNER_HOST": "partner-api"})],
        repo=tmp_path,
        sidecars_by_host={"qdrant": _sidecar("qdrant")},
    )

    assert sidecar_edges == []
    assert len(remaining) == 1
    assert remaining[0]["target"] == "ext:http"


def test_end_to_end_index_wires_python_base_settings_to_qdrant(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    (repo / "pipeline").mkdir(parents=True)

    (repo / "docker-compose.yml").write_text(
        "\n".join(
            [
                "services:",
                "  api:",
                "    image: python:3.12",
                "    environment:",
                "      QDRANT_HOST: qdrant",
                "  qdrant:",
                "    image: qdrant/qdrant:v1.12.0",
            ]
        ),
        encoding="utf-8",
    )
    (repo / "pipeline" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pipeline" / "config.py").write_text(
        "\n".join(
            [
                "from pydantic import Field",
                "from pydantic_settings import BaseSettings",
                "",
                "class PlatformSettings(BaseSettings):",
                "    QDRANT_HOST: str | None = Field(default=None)",
                "",
                "    @property",
                "    def QDRANT_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "settings = PlatformSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (repo / "pipeline" / "client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from pipeline.config import settings",
                "",
                "def check_qdrant():",
                '    return httpx.get(f"{settings.QDRANT_URL}/readyz", timeout=2.0)',
            ]
        ),
        encoding="utf-8",
    )

    run_index(
        repo,
        cache_dir=str(cache),
        docs_dir=str(docs),
        offline=True,
        force_full=True,
    )

    graph = json.loads((docs / "graph.json").read_text(encoding="utf-8"))
    http_edges = [e for e in graph["edges"] if e.get("kind") == "http_request"]
    assert any(
        e.get("target") == "svc:qdrant"
        and e.get("confidence") == "config"
        and "check_qdrant" in str(e.get("source"))
        for e in http_edges
    )
    assert not any(e.get("target") == "ext:http" for e in graph["edges"])


def test_python_settings_aliases_are_scoped_and_multi_import_works(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class SettingsA(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def QDRANT_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "class SettingsB(BaseSettings):",
                "    OTHER_HOST: str = 'example.invalid'",
                "",
                "    @property",
                "    def LEAKED_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "settings = SettingsA()",
                "other = SettingsB()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "clients.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import settings as s, other as o",
                "",
                "class QdrantClient:",
                "    def __init__(self):",
                "        self.base_url = s.QDRANT_URL",
                "",
                "    def readyz(self):",
                '        return httpx.get(f"{self.base_url}/readyz")',
                "",
                "class StripeClient:",
                "    def __init__(self, base_url: str):",
                "        self.base_url = base_url",
                "",
                "    def charge(self):",
                '        return httpx.post(f"{self.base_url}/charges")',
                "",
                "def check_qdrant():",
                "    url = s.QDRANT_URL",
                '    return httpx.get(f"{url}/health")',
                "",
                "def call_webhook(url: str):",
                "    return httpx.post(url)",
                "",
                "def check_leaked():",
                '    return httpx.get(f"{o.LEAKED_URL}/ping")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("SettingsA", "config.SettingsA", "class", 3, 8),
            _py_sym("QDRANT_URL", "config.SettingsA.QDRANT_URL", "method", 7, 8),
            _py_sym("SettingsB", "config.SettingsB", "class", 10, 15),
            _py_sym("LEAKED_URL", "config.SettingsB.LEAKED_URL", "method", 14, 15),
        ],
        "clients.py": [
            _py_sym("QdrantClient", "clients.QdrantClient", "class", 4, 9),
            _py_sym("__init__", "clients.QdrantClient.__init__", "method", 5, 6),
            _py_sym("readyz", "clients.QdrantClient.readyz", "method", 8, 9),
            _py_sym("StripeClient", "clients.StripeClient", "class", 11, 16),
            _py_sym("__init__", "clients.StripeClient.__init__", "method", 12, 13),
            _py_sym("charge", "clients.StripeClient.charge", "method", 15, 16),
            _py_sym("check_qdrant", "clients.check_qdrant", "function", 18, 20),
            _py_sym("call_webhook", "clients.call_webhook", "function", 22, 23),
            _py_sym("check_leaked", "clients.check_leaked", "function", 25, 26),
        ],
    }
    candidates = [
        _http_cand("clients.QdrantClient.readyz", "clients.py", 9),
        _http_cand("clients.StripeClient.charge", "clients.py", 16),
        _http_cand("clients.check_qdrant", "clients.py", 20),
        _http_cand("clients.call_webhook", "clients.py", 23),
        _http_cand("clients.check_leaked", "clients.py", 26),
    ]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert {(e["source_fqname"], e["target"]) for e in sidecar_edges} == {
        ("clients.QdrantClient.readyz", "svc:qdrant"),
        ("clients.check_qdrant", "svc:qdrant"),
    }
    assert {c["source_fqname"] for c in remaining} == {
        "clients.StripeClient.charge",
        "clients.call_webhook",
        "clients.check_leaked",
    }
    assert all(c["target"] == "ext:http" for c in remaining)


def test_python_settings_lowercase_and_unassigned_fields(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic import Field",
                "from pydantic_settings import BaseSettings",
                "",
                "class LowerSettings(BaseSettings):",
                "    qdrant_host: str",
                "    redis_url: str = Field(default='redis://localhost:6379')",
                "",
                "    @property",
                "    def qdrant_url(self) -> str:",
                '        return f"http://{self.qdrant_host}:6333"',
                "",
                "settings = LowerSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import settings",
                "",
                "def ping_qdrant():",
                '    return httpx.get(f"{settings.qdrant_url}/readyz")',
                "",
                "def ping_redis():",
                '    return httpx.get(f"{settings.redis_url}/ping")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("LowerSettings", "config.LowerSettings", "class", 4, 10),
            _py_sym("qdrant_url", "config.LowerSettings.qdrant_url", "method", 9, 10),
        ],
        "app.py": [
            _py_sym("ping_qdrant", "app.ping_qdrant", "function", 4, 5),
            _py_sym("ping_redis", "app.ping_redis", "function", 7, 8),
        ],
    }
    candidates = [
        _http_cand("app.ping_qdrant", "app.py", 5),
        _http_cand("app.ping_redis", "app.py", 8),
    ]
    sidecars = {"qdrant": _sidecar("qdrant"), "redis": _sidecar("redis")}
    infra_rows = [
        _infra_service("api", {"QDRANT_HOST": "qdrant", "REDIS_URL": "http://redis:6379"})
    ]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert remaining == []
    assert len(sidecar_edges) == 2
    assert {e["target"] for e in sidecar_edges} == {"svc:qdrant", "svc:redis"}


def test_python_settings_singletons_do_not_leak_across_classes(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class QdrantSettings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "class RedisSettings(BaseSettings):",
                "    REDIS_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.REDIS_HOST}:6379"',
                "",
                "class StripeSettings(BaseSettings):",
                "    STRIPE_KEY: str = 'sk_test'",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return "https://api.stripe.com"',
                "",
                "qdrant_settings = QdrantSettings()",
                "redis_settings = RedisSettings()",
                "stripe_settings = StripeSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import qdrant_settings, redis_settings, stripe_settings",
                "",
                "def call_qdrant():",
                '    return httpx.get(f"{qdrant_settings.base_url}/readyz")',
                "",
                "def call_redis():",
                '    return httpx.get(f"{redis_settings.base_url}/ping")',
                "",
                "def call_stripe():",
                '    return httpx.post(f"{stripe_settings.base_url}/charges")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("QdrantSettings", "config.QdrantSettings", "class", 3, 8),
            _py_sym("base_url", "config.QdrantSettings.base_url", "method", 7, 8),
            _py_sym("RedisSettings", "config.RedisSettings", "class", 10, 15),
            _py_sym("base_url", "config.RedisSettings.base_url", "method", 14, 15),
            _py_sym("StripeSettings", "config.StripeSettings", "class", 17, 22),
            _py_sym("base_url", "config.StripeSettings.base_url", "method", 21, 22),
        ],
        "app.py": [
            _py_sym("call_qdrant", "app.call_qdrant", "function", 4, 5),
            _py_sym("call_redis", "app.call_redis", "function", 7, 8),
            _py_sym("call_stripe", "app.call_stripe", "function", 10, 11),
        ],
    }
    candidates = [
        _http_cand("app.call_qdrant", "app.py", 5),
        _http_cand("app.call_redis", "app.py", 8),
        _http_cand("app.call_stripe", "app.py", 11),
    ]
    sidecars = {"qdrant": _sidecar("qdrant"), "redis": _sidecar("redis")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant", "REDIS_HOST": "redis"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert {(e["source_fqname"], e["target"]) for e in sidecar_edges} == {
        ("app.call_qdrant", "svc:qdrant"),
        ("app.call_redis", "svc:redis"),
    }
    assert [c["source_fqname"] for c in remaining] == ["app.call_stripe"]
    assert remaining[0]["target"] == "ext:http"


def test_python_settings_multiline_header_and_col0_docstring(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class PlatformSettings(",
                "    BaseSettings,",
                "):",
                '    """Settings',
                "at column 0.",
                '    """',
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def QDRANT_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "settings = PlatformSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import settings",
                "",
                "def readyz():",
                '    return httpx.get(f"{settings.QDRANT_URL}/readyz")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("PlatformSettings", "config.PlatformSettings", "class", 3, 13),
            _py_sym("QDRANT_URL", "config.PlatformSettings.QDRANT_URL", "method", 12, 13),
        ],
        "app.py": [_py_sym("readyz", "app.readyz", "function", 4, 5)],
    }
    candidates = [_http_cand("app.readyz", "app.py", 5)]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert remaining == []
    assert len(sidecar_edges) == 1
    assert sidecar_edges[0]["target"] == "svc:qdrant"


def test_python_settings_import_aliases_and_duplicate_names_scoped_per_file(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class QdrantSettings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "class RedisSettings(BaseSettings):",
                "    REDIS_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.REDIS_HOST}:6379"',
                "",
                "class StripeSettings(BaseSettings):",
                "    STRIPE_KEY: str = 'sk_test'",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return "https://api.stripe.com"',
                "",
                "qdrant_settings = QdrantSettings()",
                "redis_settings = RedisSettings()",
                "stripe_settings = StripeSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "qdrant_client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import qdrant_settings as cfg",
                "",
                "def ping_qdrant():",
                '    return httpx.get(f"{cfg.base_url}/readyz")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "redis_client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import redis_settings as cfg",
                "",
                "def ping_redis():",
                '    return httpx.get(f"{cfg.base_url}/ping")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "stripe_client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import stripe_settings as cfg",
                "",
                "def charge():",
                '    return httpx.post(f"{cfg.base_url}/charges")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "qdrant_mod.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from pydantic_settings import BaseSettings",
                "",
                "class Settings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "settings = Settings()",
                "",
                "def check_q():",
                '    return httpx.get(f"http://{settings.QDRANT_HOST}:6333/readyz")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "redis_mod.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from pydantic_settings import BaseSettings",
                "",
                "class Settings(BaseSettings):",
                "    REDIS_HOST: str",
                "",
                "settings = Settings()",
                "",
                "def check_r():",
                '    return httpx.get(f"http://{settings.REDIS_HOST}:6379/ping")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("QdrantSettings", "config.QdrantSettings", "class", 3, 8),
            _py_sym("base_url", "config.QdrantSettings.base_url", "method", 7, 8),
            _py_sym("RedisSettings", "config.RedisSettings", "class", 10, 15),
            _py_sym("base_url", "config.RedisSettings.base_url", "method", 14, 15),
            _py_sym("StripeSettings", "config.StripeSettings", "class", 17, 22),
            _py_sym("base_url", "config.StripeSettings.base_url", "method", 21, 22),
        ],
        "qdrant_client.py": [_py_sym("ping_qdrant", "qdrant_client.ping_qdrant", "function", 4, 5)],
        "redis_client.py": [_py_sym("ping_redis", "redis_client.ping_redis", "function", 4, 5)],
        "stripe_client.py": [_py_sym("charge", "stripe_client.charge", "function", 4, 5)],
        "qdrant_mod.py": [
            _py_sym("Settings", "qdrant_mod.Settings", "class", 4, 5),
            _py_sym("check_q", "qdrant_mod.check_q", "function", 9, 10),
        ],
        "redis_mod.py": [
            _py_sym("Settings", "redis_mod.Settings", "class", 4, 5),
            _py_sym("check_r", "redis_mod.check_r", "function", 9, 10),
        ],
    }
    candidates = [
        _http_cand("qdrant_client.ping_qdrant", "qdrant_client.py", 5),
        _http_cand("redis_client.ping_redis", "redis_client.py", 5),
        _http_cand("stripe_client.charge", "stripe_client.py", 5),
        _http_cand("qdrant_mod.check_q", "qdrant_mod.py", 10),
        _http_cand("redis_mod.check_r", "redis_mod.py", 10),
    ]
    sidecars = {"qdrant": _sidecar("qdrant"), "redis": _sidecar("redis")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant", "REDIS_HOST": "redis"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert {(e["source_fqname"], e["target"]) for e in sidecar_edges} == {
        ("qdrant_client.ping_qdrant", "svc:qdrant"),
        ("redis_client.ping_redis", "svc:redis"),
        ("qdrant_mod.check_q", "svc:qdrant"),
        ("redis_mod.check_r", "svc:redis"),
    }
    assert [c["source_fqname"] for c in remaining] == ["stripe_client.charge"]
    assert remaining[0]["target"] == "ext:http"


def test_python_settings_fallback_skipped_when_unbound_settings_exists(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class UninstantiatedQdrantSettings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "class StripeSettings(BaseSettings):",
                "    STRIPE_KEY: str = 'sk_test'",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return "https://api.stripe.com"',
                "",
                "settings = StripeSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "stripe_client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import settings",
                "",
                "def charge():",
                '    return httpx.post(f"{settings.base_url}/charges")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym(
                "UninstantiatedQdrantSettings", "config.UninstantiatedQdrantSettings", "class", 3, 8
            ),
            _py_sym("base_url", "config.UninstantiatedQdrantSettings.base_url", "method", 7, 8),
            _py_sym("StripeSettings", "config.StripeSettings", "class", 10, 15),
            _py_sym("base_url", "config.StripeSettings.base_url", "method", 14, 15),
        ],
        "stripe_client.py": [_py_sym("charge", "stripe_client.charge", "function", 4, 5)],
    }
    candidates = [_http_cand("stripe_client.charge", "stripe_client.py", 5)]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert sidecar_edges == []
    assert [c["source_fqname"] for c in remaining] == ["stripe_client.charge"]
    assert remaining[0]["target"] == "ext:http"


def test_python_settings_unbound_class_and_alias_shadowing(tmp_path: Path) -> None:
    (tmp_path / "qdrant_mod.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from pydantic_settings import BaseSettings",
                "",
                "class Settings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "settings = Settings()",
                "",
                "def ping():",
                '    return httpx.get(f"{settings.base_url}/readyz")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "stripe_mod.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from pydantic_settings import BaseSettings",
                "",
                "class Settings(BaseSettings):",
                "    STRIPE_KEY: str = 'sk_test'",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return "https://api.stripe.com"',
                "",
                "settings = Settings()",
                "",
                "def charge():",
                '    return httpx.post(f"{settings.base_url}/charges")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class QdrantSettings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "class StripeSettings(BaseSettings):",
                "    STRIPE_KEY: str = 'sk_test'",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return "https://api.stripe.com"',
                "",
                "q_settings = QdrantSettings()",
                "alias_target = QdrantSettings()",
                "stripe_settings = StripeSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "qdrant_alias_consumer.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import alias_target",
                "",
                "def ping():",
                '    return httpx.get(f"{alias_target.base_url}/readyz")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "stripe_s.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import StripeSettings",
                "",
                "q_settings = StripeSettings()",
                "",
                "def charge():",
                '    return httpx.post(f"{q_settings.base_url}/charges")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "stripe_alias.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import stripe_settings as alias_target",
                "",
                "def charge():",
                '    return httpx.post(f"{alias_target.base_url}/charges")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "qdrant_mod.py": [
            _py_sym("Settings", "qdrant_mod.Settings", "class", 4, 9),
            _py_sym("base_url", "qdrant_mod.Settings.base_url", "method", 8, 9),
            _py_sym("ping", "qdrant_mod.ping", "function", 13, 14),
        ],
        "stripe_mod.py": [
            _py_sym("Settings", "stripe_mod.Settings", "class", 4, 9),
            _py_sym("base_url", "stripe_mod.Settings.base_url", "method", 8, 9),
            _py_sym("charge", "stripe_mod.charge", "function", 13, 14),
        ],
        "config.py": [
            _py_sym("QdrantSettings", "config.QdrantSettings", "class", 3, 8),
            _py_sym("base_url", "config.QdrantSettings.base_url", "method", 7, 8),
            _py_sym("StripeSettings", "config.StripeSettings", "class", 10, 15),
            _py_sym("base_url", "config.StripeSettings.base_url", "method", 14, 15),
        ],
        "qdrant_alias_consumer.py": [
            _py_sym("ping", "qdrant_alias_consumer.ping", "function", 4, 5),
        ],
        "stripe_s.py": [_py_sym("charge", "stripe_s.charge", "function", 6, 7)],
        "stripe_alias.py": [_py_sym("charge", "stripe_alias.charge", "function", 4, 5)],
    }
    candidates = [
        _http_cand("qdrant_mod.ping", "qdrant_mod.py", 14),
        _http_cand("qdrant_alias_consumer.ping", "qdrant_alias_consumer.py", 5),
        _http_cand("stripe_mod.charge", "stripe_mod.py", 14),
        _http_cand("stripe_s.charge", "stripe_s.py", 7),
        _http_cand("stripe_alias.charge", "stripe_alias.py", 5),
    ]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert {(e["source_fqname"], e["target"]) for e in sidecar_edges} == {
        ("qdrant_mod.ping", "svc:qdrant"),
        ("qdrant_alias_consumer.ping", "svc:qdrant"),
    }
    assert {c["source_fqname"] for c in remaining} == {
        "stripe_mod.charge",
        "stripe_s.charge",
        "stripe_alias.charge",
    }
    assert all(c["target"] == "ext:http" for c in remaining)


def test_non_settings_top_level_call_does_not_poison_singleton_bindings(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class PlatformSettings(BaseSettings):",
                "    QDRANT_HOST: str",
                "",
                "    @property",
                "    def base_url(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "settings = PlatformSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "qdrant_client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import settings",
                "",
                "def ping():",
                '    return httpx.get(f"{settings.base_url}/readyz")',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "helper.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from types import SimpleNamespace",
                "",
                'settings = SimpleNamespace(base_url="https://api.example.com")',
                "",
                "def notify():",
                '    return httpx.post(f"{settings.base_url}/hook")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("PlatformSettings", "config.PlatformSettings", "class", 3, 8),
            _py_sym("base_url", "config.PlatformSettings.base_url", "method", 7, 8),
        ],
        "qdrant_client.py": [
            _py_sym("ping", "qdrant_client.ping", "function", 4, 5),
        ],
        "helper.py": [
            _py_sym("notify", "helper.notify", "function", 6, 7),
        ],
    }
    candidates = [
        _http_cand("qdrant_client.ping", "qdrant_client.py", 5),
        _http_cand("helper.notify", "helper.py", 7),
    ]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
    )

    assert {(e["source_fqname"], e["target"]) for e in sidecar_edges} == {
        ("qdrant_client.ping", "svc:qdrant"),
    }
    assert [c["source_fqname"] for c in remaining] == ["helper.notify"]
    assert remaining[0]["target"] == "ext:http"


def test_same_class_method_helper_propagation_uses_self_call_and_isolates_other_class(
    tmp_path: Path,
) -> None:
    """Tree-sitter emits 'self.<method>' for method calls; propagate only within the same class."""
    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class PlatformSettings(BaseSettings):",
                "    QDRANT_HOST: str = 'localhost'",
                "",
                "    @property",
                "    def QDRANT_URL(self) -> str:",
                '        return f"http://{self.QDRANT_HOST}:6333"',
                "",
                "settings = PlatformSettings()",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "client.py").write_text(
        "\n".join(
            [
                "import httpx",
                "from config import settings",
                "",
                "class VectorClient:",
                "    def __init__(self):",
                "        self.qdrant_endpoint = settings.QDRANT_URL",
                "",
                "    def _send(self, url: str):",
                "        return httpx.post(url)",
                "",
                "    def upsert(self):",
                '        return self._send(f"{self.qdrant_endpoint}/points")',
                "",
                "class UnrelatedClient:",
                "    def _send(self, url: str):",
                "        return httpx.post(url)",
                "",
                "    def push(self):",
                '        return self._send("https://api.unrelated.invalid/push")',
            ]
        ),
        encoding="utf-8",
    )

    symbols_by_file = {
        "config.py": [
            _py_sym("PlatformSettings", "config.PlatformSettings", "class", 3, 8),
            _py_sym("QDRANT_URL", "config.PlatformSettings.QDRANT_URL", "method", 7, 8),
        ],
        "client.py": [
            _py_sym("VectorClient", "client.VectorClient", "class", 4, 12),
            _py_sym("__init__", "client.VectorClient.__init__", "method", 5, 6),
            _py_sym("_send", "client.VectorClient._send", "method", 8, 9),
            _py_sym("upsert", "client.VectorClient.upsert", "method", 11, 12),
            _py_sym("UnrelatedClient", "client.UnrelatedClient", "class", 14, 19),
            _py_sym("_send", "client.UnrelatedClient._send", "method", 15, 16),
            _py_sym("push", "client.UnrelatedClient.push", "method", 18, 19),
        ],
    }
    facts = [
        {"file_path": "client.py", "line": 12, "kind": "call", "name_text": "self._send"},
        {"file_path": "client.py", "line": 19, "kind": "call", "name_text": "self._send"},
    ]
    candidates = [
        _http_cand("client.VectorClient._send", "client.py", 9),
        _http_cand("client.UnrelatedClient._send", "client.py", 16),
    ]
    sidecars = {"qdrant": _sidecar("qdrant")}
    infra_rows = [_infra_service("api", {"QDRANT_HOST": "qdrant"})]

    remaining, sidecar_edges, _ = resolve_config_wired_sinks(
        candidates,
        symbols_by_file,
        infra_rows,
        repo=tmp_path,
        sidecars_by_host=sidecars,
        facts=facts,
    )

    assert {(e["source_fqname"], e["target"]) for e in sidecar_edges} == {
        ("client.VectorClient._send", "svc:qdrant"),
    }
    assert [c["source_fqname"] for c in remaining] == ["client.UnrelatedClient._send"]
    assert remaining[0]["target"] == "ext:http"
