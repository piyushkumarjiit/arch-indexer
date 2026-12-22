# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-W4-8a: datastore rules, GORM precedence, config_binding -> ds:* emission,
Python settings/config literal scanner, and manifest concrete SQL drivers.
"""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.cli import main
from arch_indexer.graph import load_graph
from arch_indexer.graph_rules import classify_token_rule
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.infra_scanner import InfraScanner


def _index_repo(tmp_path: Path, name: str, files: dict[str, str]) -> dict:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    cache_dir = tmp_path / f"{name}_cache"
    rc = main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache_dir)])
    assert rc in (0, 2)
    return load_graph(repo / "docs" / "graph.json")


def _ds_ids(graph: dict) -> set[str]:
    return {ds["id"] for ds in graph.get("data_stores", [])}


def test_gorm_driver_package_precedence_over_gorm_token() -> None:
    """Concrete GORM/Go SQL driver packages must classify to their dialect, not generic gorm."""
    cases = [
        ("gorm.io/driver/sqlite", "go", "sqlite"),
        ("gorm.io/driver/mysql", "go", "mysql"),
        ("gorm.io/driver/postgres", "go", "postgres"),
        ("github.com/mattn/go-sqlite3", "go", "sqlite"),
        ("modernc.org/sqlite", "go", "sqlite"),
        ("github.com/glebarez/sqlite", "go", "sqlite"),
        ("github.com/go-sql-driver/mysql", "go", "mysql"),
    ]
    for token, eco, expected_canonical in cases:
        hit = classify_token_rule(token, ecosystem=eco)
        assert hit is not None, f"Expected match for {token}"
        assert hit[2] == expected_canonical, f"{token}: expected {expected_canonical}, got {hit[2]}"


def test_additional_anchored_package_rules_positive_and_negative() -> None:
    """Java, Python, and TS anchored datastore rules match exact targets and avoid FPs."""
    positives = [
        ("org.apache.ibatis.annotations.Mapper", "maven", "mybatis"),
        ("org.mybatis.spring.annotation.MapperScan", "maven", "mybatis"),
        ("org.springframework.ai.vectorstore.VectorStore", "maven", "vector_store"),
        ("org.springframework.cache.annotation.Cacheable", "maven", "cache"),
        ("org.hsqldb.jdbc.JDBCDriver", "maven", "hsqldb"),
        ("io.vertx.jdbcclient.JDBCPool", "maven", "jdbc"),
        ("io.vertx.sqlclient.Pool", "maven", "sql"),
        ("io.vertx.pgclient.PgPool", "maven", "postgres"),
        ("io.vertx.mysqlclient.MySQLPool", "maven", "mysql"),
        ("io.vertx.redis.client.Redis", "maven", "redis"),
        ("io.vertx.core.file.FileSystem", "maven", "filesystem"),
        ("java.nio.file.Files.readString", "maven", "filesystem"),
        ("flask_sqlalchemy.SQLAlchemy", "pypi", "sqlalchemy"),
        ("multer.diskStorage", "npm", "filesystem"),
    ]
    for token, eco, expected in positives:
        hit = classify_token_rule(token, ecosystem=eco)
        assert hit is not None, f"Expected match for {token} ({eco})"
        assert hit[2] == expected, f"{token}: expected {expected}, got {hit[2]}"

    neg_multer = classify_token_rule("multer.memoryStorage", ecosystem="npm")
    assert neg_multer is None or neg_multer[2] != "filesystem"


def test_application_properties_hostless_datastore_urls_emit_boundaries(tmp_path: Path) -> None:
    """Hostless JDBC/SQLite/asyncpg/Redis URLs in config files emit ds:* boundaries."""
    graph = _index_repo(
        tmp_path,
        "props_hostless",
        {
            "src/main/resources/application.properties": (
                "spring.datasource.url=jdbc:sqlite:dev.db\n"
                "app.hsqldb.url=jdbc:hsqldb:mem:testdb\n"
                "app.h2.url=jdbc:h2:mem:appdb\n"
                "app.asyncpg.dsn=postgresql+asyncpg:///app\n"
                "app.redis.dsn=rediss:///0\n"
                "app.mongo.uri=mongodb+srv://cluster.example.com/app\n"
                "spring.datasource.password=super-secret-value\n"
            ),
            "src/App.java": "package com.acme; public class App {}\n",
        },
    )
    ds = _ds_ids(graph)
    assert "ds:sqlite" in ds
    assert "ds:hsqldb" in ds
    assert "ds:h2" in ds
    assert "ds:postgres" in ds
    assert "ds:redis" in ds
    assert "ds:mongodb" in ds


def test_secret_keys_remain_redacted_in_config_bindings(tmp_path: Path) -> None:
    """Secret keys in config files and Python settings must remain redacted (value: None)."""
    repo = tmp_path / "secrets_repo"
    repo.mkdir()
    props = repo / "application.properties"
    props.write_text(
        "spring.datasource.password=jdbc:postgresql://secret-host/db\napi.secret=my-secret-token\n",
        encoding="utf-8",
    )
    py_cfg = repo / "settings.py"
    py_cfg.write_text(
        'DB_PASSWORD = "postgresql://user:pass@secret-db/prod"\n'
        'REDIS_URL = "redis://localhost:6379/0"\n',
        encoding="utf-8",
    )
    plugin = InfraScanner()
    unit = IndexUnit(
        unit_id="infra:root",
        name="infra",
        language="infra",
        root_dir=repo,
        files=[props, py_cfg],
    )
    result = plugin.index_unit_tier2(unit)
    bindings = [
        json.loads(art["summary_json"])
        for art in result.infra_artifacts
        if json.loads(art["summary_json"]).get("type") == "config_binding"
    ]
    by_key = {b["key"]: b for b in bindings}
    assert by_key["spring.datasource.password"]["value"] is None
    assert by_key["api.secret"]["value"] is None
    assert "DB_PASSWORD" not in by_key or by_key["DB_PASSWORD"]["value"] is None
    assert by_key["REDIS_URL"]["value"] == "redis://localhost:6379/0"


def test_python_settings_and_config_scanner_emits_datastores(tmp_path: Path) -> None:
    """Python settings*.py / config*.py literals emit config_binding -> ds:* boundaries."""
    graph = _index_repo(
        tmp_path,
        "py_settings",
        {
            "hc/settings.py": (
                "import os\n"
                "DATABASES = {\n"
                '    "default": {\n'
                '        "ENGINE": "django.db.backends.sqlite3",\n'
                '        "NAME": "db.sqlite3",\n'
                "    }\n"
                "}\n"
                'REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")\n'
            ),
            "app/config.py": (
                "import os\n"
                'DB_DSN = os.getenv("DB_DSN", "postgresql+asyncpg://localhost/app")\n'
                'FALLBACK_SQLITE = Field(default="sqlite:///./local.db")\n'
            ),
            "tests/test_settings.py": ('TEST_DB = "mysql+pymysql://localhost/should_not_scan"\n'),
        },
    )
    ds = _ds_ids(graph)
    assert "ds:sqlite" in ds
    assert "ds:redis" in ds
    assert "ds:postgres" in ds
    assert "ds:mysql" not in ds


def test_manifest_concrete_sql_drivers_emit_and_ignore_generic_deps(tmp_path: Path) -> None:
    """Concrete SQL driver coordinates in manifests emit ds:*; generic deps emit 0."""
    # Positive: Maven pom.xml with mysql-connector-j
    g_maven = _index_repo(
        tmp_path,
        "maven_driver",
        {
            "pom.xml": (
                "<project><dependencies>\n"
                "  <dependency><groupId>com.mysql</groupId>"
                "<artifactId>mysql-connector-j</artifactId></dependency>\n"
                "</dependencies></project>\n"
            ),
            "src/Main.java": "public class Main {}\n",
        },
    )
    assert "ds:mysql" in _ds_ids(g_maven)

    # Positive: npm package.json with pg + mysql2 + better-sqlite3
    g_npm = _index_repo(
        tmp_path,
        "npm_drivers",
        {
            "package.json": json.dumps(
                {"dependencies": {"pg": "^8.11.0", "mysql2": "^3.0.0", "better-sqlite3": "^9.0.0"}}
            ),
            "index.ts": "export const ok = true;\n",
        },
    )
    npm_ds = _ds_ids(g_npm)
    assert {"ds:postgres", "ds:mysql", "ds:sqlite"} <= npm_ds

    # Negative: generic non-driver Maven deps emit 0 datastores
    g_neg = _index_repo(
        tmp_path,
        "maven_generic",
        {
            "pom.xml": (
                "<project><dependencies>\n"
                "  <dependency><groupId>org.springframework.boot</groupId>"
                "<artifactId>spring-boot-starter-web</artifactId></dependency>\n"
                "  <dependency><groupId>org.apache.commons</groupId>"
                "<artifactId>commons-lang3</artifactId></dependency>\n"
                "</dependencies></project>\n"
            ),
            "src/Main.java": "public class Main {}\n",
        },
    )
    assert _ds_ids(g_neg) == set()


def test_incremental_python_config_reindex_skips_and_does_not_duplicate_infra_rows(
    tmp_path: Path,
) -> None:
    """Incremental re-index with Python config files preserves exact infra_artifacts count."""
    from arch_indexer.store import IndexStore

    repo = tmp_path / "inc_py_cfg"
    repo.mkdir()
    (repo / "app").mkdir()
    settings_path = repo / "app" / "settings.py"
    settings_path.write_text('REDIS_URL = "redis://localhost:6379/0"\n', encoding="utf-8")
    (repo / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")
    cache_dir = tmp_path / "inc_py_cfg_cache"

    rc1 = main(["index", str(repo), "--offline", "--cache-dir", str(cache_dir)])
    assert rc1 in (0, 2)
    db_path = next(cache_dir.rglob("index.db"))
    with IndexStore(db_path) as store:
        rows_after_1 = store.conn.execute(
            "SELECT file_path, line, summary_json FROM infra_artifacts WHERE file_path = ?",
            ("app/settings.py",),
        ).fetchall()
    assert len(rows_after_1) == 1

    # Second incremental run with no changes: must skip and not duplicate rows.
    rc2 = main(["index", str(repo), "--offline", "--cache-dir", str(cache_dir)])
    assert rc2 in (0, 2)
    with IndexStore(db_path) as store:
        rows_after_2 = store.conn.execute(
            "SELECT file_path, line, summary_json FROM infra_artifacts WHERE file_path = ?",
            ("app/settings.py",),
        ).fetchall()
    assert len(rows_after_2) == 1

    # Third incremental run after modifying settings.py: must replace, not append.
    settings_path.write_text('DB_URL = "postgresql://localhost:5432/app"\n', encoding="utf-8")
    rc3 = main(["index", str(repo), "--offline", "--cache-dir", str(cache_dir)])
    assert rc3 in (0, 2)
    with IndexStore(db_path) as store:
        rows_after_3 = store.conn.execute(
            "SELECT file_path, line, summary_json FROM infra_artifacts WHERE file_path = ?",
            ("app/settings.py",),
        ).fetchall()
    assert len(rows_after_3) == 1
    assert json.loads(rows_after_3[0][2])["key"] == "DB_URL"


def test_host_bearing_jdbc_urls_emit_datastore_boundaries(tmp_path: Path) -> None:
    """Host-bearing JDBC URLs for sqlserver, oracle, h2, and hsqldb emit ds:* boundaries."""
    graph = _index_repo(
        tmp_path,
        "jdbc_hosts",
        {
            "src/main/resources/application.properties": (
                "ds.mssql.url=jdbc:sqlserver://localhost:1433;databaseName=app\n"
                "ds.oracle.url=jdbc:oracle://localhost:1521/xe\n"
                "ds.h2.url=jdbc:h2://localhost:9092/~/test\n"
                "ds.hsqldb.url=jdbc:hsqldb://localhost/xdb\n"
            ),
            "src/App.java": "public class App {}\n",
        },
    )
    ds = _ds_ids(graph)
    assert {"ds:sqlserver", "ds:oracle", "ds:h2", "ds:hsqldb"} <= ds


def test_python_config_file_skips_test_paths_even_with_include_tests(tmp_path: Path) -> None:
    """Test settings/config files are excluded from InfraScanner even with --include-tests."""
    from arch_indexer.core.toolchain import is_python_config_file

    assert not is_python_config_file("tests/test_settings.py")
    assert not is_python_config_file("app/test_config.py")
    assert is_python_config_file("app/settings.py")

    repo = tmp_path / "inc_tests_py_cfg"
    repo.mkdir()
    (repo / "tests").mkdir()
    (repo / "tests" / "test_settings.py").write_text(
        'TEST_DB = "mysql+pymysql://localhost/testdb"\n', encoding="utf-8"
    )
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    cache_dir = tmp_path / "inc_tests_py_cfg_cache"
    rc = main(
        [
            "index",
            str(repo),
            "--offline",
            "--force-full",
            "--include-tests",
            "--cache-dir",
            str(cache_dir),
        ]
    )
    assert rc in (0, 2)
    graph = load_graph(repo / "docs" / "graph.json")
    assert "ds:mysql" not in _ds_ids(graph)


def test_manifest_sql_drivers_respect_scope_and_skip_test_dev_deps(tmp_path: Path) -> None:
    """Test/excluded manifests and test/dev dependency scopes must not emit ds:* boundaries."""
    graph = _index_repo(
        tmp_path,
        "manifest_scope_and_dev",
        {
            "pom.xml": (
                "<project><dependencies>\n"
                "  <dependency><groupId>com.h2database</groupId>"
                "<artifactId>h2</artifactId><scope>test</scope></dependency>\n"
                "</dependencies></project>\n"
            ),
            "package.json": json.dumps({"devDependencies": {"better-sqlite3": "^9.0.0"}}),
            "build.gradle": 'testImplementation("org.postgresql:postgresql:42.7.0")\n',
            "tests/package.json": json.dumps({"dependencies": {"mysql2": "^3.0.0"}}),
            "vendor/package.json": json.dumps({"dependencies": {"pg": "^8.11.0"}}),
            "src/Main.java": "public class Main {}\n",
        },
    )
    assert _ds_ids(graph) == set()


def test_python_config_secret_redaction_covers_attributes_and_env_vars(tmp_path: Path) -> None:
    """Attribute assignments and secret env vars in Python config files must be redacted."""
    repo = tmp_path / "py_secret_patterns"
    repo.mkdir()
    py_cfg = repo / "settings.py"
    py_cfg.write_text(
        "import os\n"
        "class Cfg:\n"
        "    def __init__(self):\n"
        '        self.db_password = "postgresql://user:pass@secret-db/prod"\n'
        '        self.api_token: str = "redis://:secret@redis-host:6379/0"\n'
        'dsn = os.getenv("DB_PASSWORD", "postgresql://user:pass@secret-db/prod")\n'
        'PUBLIC_REDIS = os.getenv("REDIS_URL", "redis://localhost:6379/0")\n',
        encoding="utf-8",
    )
    plugin = InfraScanner()
    unit = IndexUnit(
        unit_id="infra:root",
        name="infra",
        language="infra",
        root_dir=repo,
        files=[py_cfg],
    )
    result = plugin.index_unit_tier2(unit)
    bindings = [
        json.loads(art["summary_json"])
        for art in result.infra_artifacts
        if json.loads(art["summary_json"]).get("type") == "config_binding"
    ]
    by_key = {b["key"]: b for b in bindings}
    assert by_key["db_password"]["value"] is None
    assert by_key["api_token"]["value"] is None
    assert by_key["dsn"]["value"] is None
    assert by_key["PUBLIC_REDIS"]["value"] == "redis://localhost:6379/0"


def test_python_unit_rename_preserves_unchanged_config_infra_artifacts(tmp_path: Path) -> None:
    """Renaming/replacing a Python unit must not wipe infra_artifacts for unchanged config files."""
    from arch_indexer.store import IndexStore

    repo = tmp_path / "py_unit_rename"
    repo.mkdir()
    (repo / "app").mkdir()
    (repo / "app" / "settings.py").write_text(
        'REDIS_URL = "redis://localhost:6379/0"\n', encoding="utf-8"
    )
    (repo / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")
    cache_dir = tmp_path / "py_unit_rename_cache"

    rc1 = main(["index", str(repo), "--offline", "--cache-dir", str(cache_dir)])
    assert rc1 in (0, 2)
    assert "ds:redis" in _ds_ids(load_graph(repo / "docs" / "graph.json"))

    # Add a nested pyproject.toml so the Python unit ID changes from python:root to python:app
    # while app/settings.py remains unchanged.
    (repo / "app" / "pyproject.toml").write_text('[project]\nname = "app"\n', encoding="utf-8")
    rc2 = main(["index", str(repo), "--offline", "--cache-dir", str(cache_dir)])
    assert rc2 in (0, 2)
    db_path = next(cache_dir.rglob("index.db"))
    with IndexStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT file_path, line, summary_json FROM infra_artifacts WHERE file_path = ?",
            ("app/settings.py",),
        ).fetchall()
    assert len(rows) == 1
    assert "ds:redis" in _ds_ids(load_graph(repo / "docs" / "graph.json"))
