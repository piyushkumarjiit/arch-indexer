import json
import subprocess
from pathlib import Path

from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_ERROR, EXIT_OK, main
from arch_indexer.store import IndexStore

FIXTURE_FILES = {
    "app/__init__.py": "",
    "app/main.py": """\
from fastapi import FastAPI

from app.service import create_order

app = FastAPI()


@app.post("/orders")
def handle_order():
    return create_order()
""",
    "app/service.py": """\
from app.audit import log_event
from app.store import save_order


def create_order():
    save_order()
    log_event()
    return {}
""",
    "app/store.py": """\
def save_order():
    db.session.execute("INSERT INTO orders VALUES (1)")
""",
    "app/audit.py": """\
import requests


def log_event():
    requests.post("https://audit.example/events")
""",
}


def _write_fixture(repo: Path) -> None:
    for rel_path, content in FIXTURE_FILES.items():
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


def _index(repo: Path, cache: Path, capsys) -> None:
    assert main(["index", str(repo), "--cache-dir", str(cache)]) == EXIT_DELTA_DETECTED
    capsys.readouterr()  # discard the indexer summary so query tests see only query output


def _query(capsys, *args: str) -> tuple[int, str, str]:
    code = main(["query", *args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _json(out: str) -> dict:
    return json.loads(out)


def test_query_missing_index_exits_error_without_creating_cache(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"

    code, out, err = _query(capsys, str(repo), "def", "anything", "--cache-dir", str(cache))

    assert code == EXIT_ERROR
    assert out == ""
    assert "no index found" in err
    assert "arch-indexer index" in err
    assert not (cache / "repos").exists()


def test_def_resolves_name_and_fqname_and_rejects_unknown(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, err = _query(capsys, str(repo), "def", "create_order", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip() == "app/service.py:5 function app.service.create_order"
    assert err == ""

    code, out, _ = _query(
        capsys, str(repo), "def", "app.service.create_order", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert out.strip() == "app/service.py:5 function app.service.create_order"

    code, out, err = _query(capsys, str(repo), "def", "missing_symbol", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "symbol not found: missing_symbol" in err


def test_def_json(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(
        capsys, str(repo), "def", "create_order", "--json", "--cache-dir", str(cache)
    )

    assert code == EXIT_OK
    payload = _json(out)
    assert payload["count"] == 1
    definition = payload["definitions"][0]
    assert definition["fqname"] == "app.service.create_order"
    assert (definition["file_path"], definition["start_line"]) == ("app/service.py", 5)


def test_refs_limit_and_json(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, err = _query(
        capsys, str(repo), "refs", "create_order", "--kind", "all", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    rows = out.strip().splitlines()
    assert rows == [
        "app/main.py:3 import app.service.create_order <- ?",
        "app/main.py:10 call app.service.create_order <- app.main.handle_order",
    ]
    assert err == ""

    code, out, err = _query(
        capsys,
        str(repo),
        "refs",
        "create_order",
        "--kind",
        "all",
        "--limit",
        "1",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["kinds"] == ["call", "import", "read", "type", "write"]
    assert payload["count"] == 2
    assert payload["returned"] == 1
    assert payload["truncated"] is True
    assert len(payload["references"]) == 1
    assert "showing 1 of 2 references" in err

    code, out, err = _query(capsys, str(repo), "refs", "missing_symbol", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "symbol not found: missing_symbol" in err


def test_file_symbols_and_unknown_file(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(
        capsys, str(repo), "file-symbols", "app/service.py", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert out.strip() == "app/service.py:5 function app.service.create_order"

    code, out, err = _query(
        capsys, str(repo), "file-symbols", "app/missing.py", "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert out == ""
    assert "file not indexed: app/missing.py" in err


def test_entrypoints_filter_and_json(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(
        capsys, str(repo), "entrypoints", "--module", "app", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert out.strip() == "app/main.py:9 http POST /orders app.main.handle_order id=1"

    code, out, _ = _query(capsys, str(repo), "entrypoints", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["count"] == 1
    entrypoint = payload["entrypoints"][0]
    assert entrypoint["route_or_trigger"] == "/orders"
    assert entrypoint["symbol_fqname"] == "app.main.handle_order"
    assert entrypoint["line"] == 9
    assert entrypoint["symbol_line"] == entrypoint["line"]
    assert entrypoint["module"] == "app.main"

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--module", "nope", "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert out == ""
    assert "module not found: nope" in err


def test_module_summary_text_and_json(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(
        capsys, str(repo), "module-summary", "app", "--section", "all", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    lines = out.strip().splitlines()
    assert lines[0] == "# module app files=5 symbols=5 entrypoints=1"
    assert "app/store.py:1 python tree-sitter" in lines
    assert "app/store.py:1 function app.store.save_order" in lines
    assert "app/main.py:9 http POST /orders app.main.handle_order id=1" in lines

    code, out, _ = _query(
        capsys, str(repo), "module-summary", "app.service", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["module"] == "app.service"
    assert payload["counts"] == {"files": 1, "symbols": 1, "entrypoints": 0}
    assert payload["files"][0]["path"] == "app/service.py"

    code, out, err = _query(capsys, str(repo), "module-summary", "nope", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "module not found: nope" in err


def test_module_summary_accepts_graph_module_ids_and_bare_keys(tmp_path: Path, capsys):
    """Work packets name modules mod:<key> (graph/master-index); module-summary must accept it."""
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    master = json.loads(
        next((cache / "repos").glob("*/master-index.json")).read_text(encoding="utf-8")
    )
    master_by_id = {module["id"]: module for module in master["modules"]}
    assert {module["id"] for module in graph["modules"]} == set(master_by_id)

    for record in graph["modules"]:
        code, out, _ = _query(
            capsys,
            str(repo),
            "module-summary",
            record["id"],
            "--json",
            "--cache-dir",
            str(cache),
        )
        assert code == EXIT_OK
        payload = _json(out)
        assert [file["path"] for file in payload["files"]] == master_by_id[record["id"]]["files"]

        # The bare key is the other spelling a packet or master-index reader may use.
        code, out, _ = _query(
            capsys,
            str(repo),
            "module-summary",
            record["name"],
            "--json",
            "--cache-dir",
            str(cache),
        )
        assert code == EXIT_OK
        assert set(master_by_id[record["id"]]["files"]) <= {
            file["path"] for file in _json(out)["files"]
        }

    # The dotted package namespace keeps selecting a package slice.
    code, out, _ = _query(
        capsys, str(repo), "module-summary", "app.service", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert [file["path"] for file in payload["files"]] == ["app/service.py"]

    # An explicit mod: id does not fall back to dotted package prefixes.
    code, _, err = _query(
        capsys, str(repo), "module-summary", "mod:app.service", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert "module not found: mod:app.service" in err

    entry_module = next(module for module in master["modules"] if "app/main.py" in module["files"])
    code, out, _ = _query(
        capsys,
        str(repo),
        "entrypoints",
        "--module",
        entry_module["id"],
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    assert "app.main.handle_order" in out


def test_entrypoint_symbol_line_is_the_citation_definition_line(tmp_path: Path, capsys):
    """entrypoints exposes the definition line that check-citations accepts."""
    repo = tmp_path / "repo"
    repo.mkdir()
    source_lines = ["x = 1"] * 8 + ["def handler():", "    return 1"]
    source_path = repo / "src" / "app.py"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("\n".join(source_lines) + "\n", encoding="utf-8")
    cache = tmp_path / "cache"

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_files(
            [
                {
                    "path": "src/app.py",
                    "language": "python",
                    "sha256": "a" * 64,
                    "line_count": len(source_lines),
                    "module": "src.app",
                    "tier": "tree-sitter",
                }
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "src.app.handler",
                    "name": "handler",
                    "kind": "function",
                    "file_path": "src/app.py",
                    "start_line": 9,
                    "end_line": 10,
                    "body_sha256": "b" * 64,
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "handler",
                    "method": "GET",
                    "route_or_trigger": "/items",
                    "file_path": "src/app.py",
                    "line": 3,
                    "symbol_fqname": "src.app.handler",
                    "auth_symbols_json": "[]",
                }
            ]
        )

    code, out, _ = _query(capsys, str(repo), "entrypoints", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    entrypoint = _json(out)["entrypoints"][0]
    assert (entrypoint["line"], entrypoint["symbol_line"]) == (3, 9)

    code, out, _ = _query(capsys, str(repo), "entrypoints", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip().endswith("symbol_line=9")

    draft = repo / "docs" / ".drafts" / "packet.md"
    draft.parent.mkdir(parents=True)

    # The registration/annotation line is not a definition: the citation check rejects it.
    draft.write_text(
        "Items are served[^1].\n\n[^1]: `src/app.py:3` \u2014 `handler`\n",
        encoding="utf-8",
    )
    code = main(["check-citations", str(repo), "--file", "docs/.drafts/packet.md"])
    assert code == 3

    # Citing symbol_line follows the one convention check-citations enforces.
    draft.write_text(
        "Items are served[^1].\n\n[^1]: `src/app.py:9` \u2014 `handler`\n",
        encoding="utf-8",
    )
    code = main(["check-citations", str(repo), "--file", "docs/.drafts/packet.md"])
    assert code == 0


def test_entrypoint_symbol_line_falls_back_for_cross_file_handler(tmp_path: Path, capsys):
    """Cross-file handlers keep symbol_line in the entrypoint's file so citations stay valid."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "routes.ts").write_text(
        'import { getItems } from "./handlers";\napp.get("/items", getItems);\n',
        encoding="utf-8",
    )
    (repo / "src" / "handlers.ts").write_text(
        "\n" * 19 + "export function getItems() {\n  return [];\n}\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_files(
            [
                {
                    "path": "src/routes.ts",
                    "language": "typescript",
                    "sha256": "a" * 64,
                    "line_count": 2,
                    "module": "src.routes",
                    "tier": "tree-sitter",
                },
                {
                    "path": "src/handlers.ts",
                    "language": "typescript",
                    "sha256": "b" * 64,
                    "line_count": 22,
                    "module": "src.handlers",
                    "tier": "tree-sitter",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "src.handlers.getItems",
                    "name": "getItems",
                    "kind": "function",
                    "file_path": "src/handlers.ts",
                    "start_line": 20,
                    "end_line": 22,
                    "body_sha256": "c" * 64,
                }
            ]
        )
        store.insert_entrypoints(
            [
                {
                    "kind": "http",
                    "name": "getItems",
                    "method": "GET",
                    "route_or_trigger": "/items",
                    "file_path": "src/routes.ts",
                    "line": 2,
                    "symbol_fqname": "src.handlers.getItems",
                    "auth_symbols_json": "[]",
                }
            ]
        )

    code, out, _ = _query(capsys, str(repo), "entrypoints", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    entrypoint = _json(out)["entrypoints"][0]
    assert entrypoint["file_path"] == "src/routes.ts"
    assert (entrypoint["line"], entrypoint["symbol_line"]) == (2, 2)

    code, out, _ = _query(capsys, str(repo), "entrypoints", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert "symbol_line=" not in out

    draft = repo / "docs" / ".drafts" / "packet.md"
    draft.parent.mkdir(parents=True)
    citation = f"{entrypoint['file_path']}:{entrypoint['symbol_line']}"
    draft.write_text(
        f"Items are served[^1].\n\n[^1]: `{citation}` \u2014 `getItems`\n",
        encoding="utf-8",
    )
    code = main(
        [
            "check-citations",
            str(repo),
            "--file",
            "docs/.drafts/packet.md",
            "--cache-dir",
            str(cache),
        ]
    )
    assert code == 0


def test_flow_trace_walks_calls_and_marks_sinks(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(capsys, str(repo), "flow-trace", "1", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip().splitlines() == [
        "0 app/main.py:9 app.main.handle_order",
        "1 app/main.py:10 app.main.handle_order -> app.service.create_order",
        "2 app/service.py:6 app.service.create_order -> app.store.save_order",
        "2 app/service.py:7 app.service.create_order -> app.audit.log_event",
        "3 app/store.py:2 [datastore] app.store.save_order -> db.session.execute",
        "3 app/audit.py:5 [external-sink] app.audit.log_event -> requests.post",
    ]

    code, out, _ = _query(capsys, str(repo), "flow-trace", "1", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["entrypoint"]["id"] == 1
    assert payload["root_symbol"]["fqname"] == "app.main.handle_order"
    sinks = {step["callee"]: step["sink"] for step in payload["steps"] if step["sink"]}
    assert sinks == {
        "db.session.execute": "datastore",
        "requests.post": "external-sink",
    }


def test_flow_trace_depth_bound_and_unknown_entrypoint(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(
        capsys, str(repo), "flow-trace", "1", "--depth", "2", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    lines = out.strip().splitlines()
    assert len(lines) == 4
    assert not any("datastore" in line or "external-sink" in line for line in lines)

    code, out, err = _query(capsys, str(repo), "flow-trace", "999", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "entrypoint not found: 999" in err

    code, out, err = _query(capsys, str(repo), "flow-trace", "not-an-id", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "invalid entrypoint id: not-an-id" in err

    code, out, err = _query(capsys, str(repo), "flow-trace", "ep:1", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "invalid entrypoint id: ep:1" in err


def test_query_output_is_deterministic(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    commands = [
        ("def", "create_order"),
        ("refs", "create_order"),
        ("file-symbols", "app/service.py"),
        ("entrypoints",),
        ("module-summary", "app"),
        ("flow-trace", "1"),
    ]
    for command in commands:
        first_code, first_out, _ = _query(capsys, str(repo), *command, "--cache-dir", str(cache))
        second_code, second_out, _ = _query(capsys, str(repo), *command, "--cache-dir", str(cache))
        assert (first_code, first_out) == (second_code, second_out)


def _entrypoint_id(capsys, repo: Path, cache: Path, kind: str) -> int:
    code, out, err = _query(capsys, str(repo), "entrypoints", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    matches = [e for e in _json(out)["entrypoints"] if e["kind"] == kind]
    assert len(matches) == 1, matches
    return matches[0]["id"]


def test_flow_trace_expands_project_symbols_named_like_sinks(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        """\
from fastapi import FastAPI

from app.client import fetch

app = FastAPI()


@app.get("/data")
def handler():
    return fetch("/data")
"""
    )
    (repo / "app" / "client.py").write_text(
        """\
import requests


def fetch(url):
    return _load(url)


def _load(url):
    return requests.get(url)
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    entrypoint_id = _entrypoint_id(capsys, repo, cache, "http")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(entrypoint_id), "--cache-dir", str(cache)
    )

    assert code == EXIT_OK, err
    assert out.strip().splitlines() == [
        "0 app/main.py:9 app.main.handler",
        "1 app/main.py:10 app.main.handler -> app.client.fetch",
        "2 app/client.py:5 app.client.fetch -> app.client._load",
        "3 app/client.py:9 [external-sink] app.client._load -> requests.get",
    ]


def test_flow_trace_does_not_label_root_symbol_as_sink(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        """\
import requests
from fastapi import FastAPI

app = FastAPI()


@app.get("/ping")
def fetch():
    return requests.get("https://example.test")
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    entrypoint_id = _entrypoint_id(capsys, repo, cache, "http")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(entrypoint_id), "--cache-dir", str(cache)
    )

    assert code == EXIT_OK, err
    assert out.strip().splitlines() == [
        "0 app/main.py:8 app.main.fetch",
        "1 app/main.py:9 [external-sink] app.main.fetch -> requests.get",
    ]


def test_flow_trace_drops_bare_open_fetch_got_and_matches_exact_axios(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        """\
import tarfile

from fastapi import FastAPI

app = FastAPI()


@app.get("/archive")
def unpack():
    tarfile.open("a.tar")
    open("b.txt")
    fetch("https://example.test")
    got("https://example.test")
    client.axios("https://example.test")
    return axios("https://example.test")
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    entrypoint_id = _entrypoint_id(capsys, repo, cache, "http")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(entrypoint_id), "--cache-dir", str(cache)
    )

    assert code == EXIT_OK, err
    assert out.strip().splitlines() == [
        "0 app/main.py:9 app.main.unpack",
        "1 app/main.py:10 app.main.unpack -> tarfile.open",
        "1 app/main.py:11 app.main.unpack -> open",
        "1 app/main.py:12 app.main.unpack -> fetch",
        "1 app/main.py:13 app.main.unpack -> got",
        "1 app/main.py:14 app.main.unpack -> client.axios",
        "1 app/main.py:15 [external-sink] app.main.unpack -> axios",
    ]


def test_flow_trace_does_not_label_ambiguous_session_calls_as_datastore(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        """\
import requests
from fastapi import FastAPI

app = FastAPI()


@app.get("/session")
def call():
    session = requests.Session()
    session.get("https://example.test")
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    entrypoint_id = _entrypoint_id(capsys, repo, cache, "http")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(entrypoint_id), "--cache-dir", str(cache)
    )

    assert code == EXIT_OK, err
    assert out.strip().splitlines() == [
        "0 app/main.py:8 app.main.call",
        "1 app/main.py:9 app.main.call -> requests.Session",
        "1 app/main.py:10 app.main.call -> session.get",
    ]


def test_flow_trace_resolves_module_scope_entrypoint_via_synthetic_symbols(tmp_path: Path, capsys):
    """Spec §7.1: flow-trace resolves main/cli via synthetic_symbols."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "cli.py").write_text(
        """\
def build_parser():
    from argparse import ArgumentParser

    return ArgumentParser()


def run():
    import requests

    requests.get("https://example.test")


if __name__ == "__main__":
    build_parser().parse_args()
    run()
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    cli_id = _entrypoint_id(capsys, repo, cache, "cli")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(cli_id), "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert json.loads(out)["root_symbol"]["fqname"].startswith("app.cli.")

    main_id = _entrypoint_id(capsys, repo, cache, "main")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(main_id), "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = json.loads(out)
    assert payload["root_symbol"]["fqname"] == "app.cli.__main__"

    # Synthetic symbols remain hidden from query def / query file-symbols.
    fs_code, fs_out, _ = _query(
        capsys, str(repo), "file-symbols", "app/cli.py", "--cache-dir", str(cache)
    )
    assert fs_code == EXIT_OK
    assert "__main__" not in fs_out
    assert "<module>" not in fs_out


def test_flow_trace_roots_at_synthetic_block_instead_of_a_later_symbol(tmp_path: Path, capsys):
    """Spec §7.1: main entrypoint resolves its __main__ block, never a later function."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "script.py").write_text(
        """\
import requests


def run():
    requests.get("https://example.test")


if __name__ == "__main__":
    run()


def later():
    return None
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    main_id = _entrypoint_id(capsys, repo, cache, "main")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(main_id), "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = json.loads(out)
    assert payload["root_symbol"]["fqname"] == "app.script.__main__"
    assert "later" not in json.dumps(payload)


def test_flow_trace_errors_for_module_level_typescript_api_call(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "main.ts").write_text(
        """\
const payload = {};

fetch("https://api.example.test/data", payload);

export function unrelated(): number {
  return 1;
}
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    api_call_id = _entrypoint_id(capsys, repo, cache, "api_call")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(api_call_id), "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert out == ""
    assert "no traceable symbol" in err


def test_flow_trace_labels_library_sinks_by_qualified_suffix(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        """\
import sqlalchemy
from kafka import KafkaProducer

from fastapi import FastAPI

app = FastAPI()


@app.get("/jobs")
def publish():
    sqlalchemy.create_engine("sqlite://")
    KafkaProducer(bootstrap_servers="localhost")
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    entrypoint_id = _entrypoint_id(capsys, repo, cache, "http")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(entrypoint_id), "--cache-dir", str(cache)
    )

    assert code == EXIT_OK, err
    assert out.strip().splitlines() == [
        "0 app/main.py:10 app.main.publish",
        "1 app/main.py:11 [datastore] app.main.publish -> sqlalchemy.create_engine",
        "1 app/main.py:12 [datastore] app.main.publish -> KafkaProducer",
    ]


def test_flow_trace_does_not_label_qualified_library_open_as_datastore(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "main.py").write_text(
        """\
from PIL import Image

from fastapi import FastAPI

app = FastAPI()


@app.get("/preview")
def preview():
    return Image.open("photo.png")
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    entrypoint_id = _entrypoint_id(capsys, repo, cache, "http")
    code, out, err = _query(
        capsys, str(repo), "flow-trace", str(entrypoint_id), "--cache-dir", str(cache)
    )

    assert code == EXIT_OK, err
    assert out.strip().splitlines() == [
        "0 app/main.py:9 app.main.preview",
        "1 app/main.py:10 app.main.preview -> Image.open",
    ]


def test_refs_on_defined_unreferenced_symbol_reports_zero(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, err = _query(capsys, str(repo), "refs", "handle_order", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out == "# 0 references to app.main.handle_order\n"
    assert err == ""

    code, out, err = _query(
        capsys, str(repo), "refs", "handle_order", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert err == ""
    payload = _json(out)
    assert payload == {
        "query": "handle_order",
        "kinds": ["call", "read", "type", "write"],
        "count": 0,
        "returned": 0,
        "limit": 100,
        "truncated": False,
        "references": [],
    }


def test_query_matching_is_case_sensitive_for_symbols_and_modules(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("")
    (repo / "app" / "models.py").write_text(
        """\
class User:
    pass
"""
    )
    (repo / "app" / "routes.py").write_text(
        """\
from fastapi import FastAPI

from app.models import User

app = FastAPI()


@app.get("/users")
def user():
    return User()


def call_user():
    return user()
"""
    )
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    code, out, _ = _query(
        capsys, str(repo), "refs", "User", "--kind", "all", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert out.strip().splitlines() == [
        "app/routes.py:3 import app.models.User <- ?",
        "app/routes.py:10 call app.models.User <- app.routes.user",
    ]

    code, out, err = _query(capsys, str(repo), "def", "routes.User", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "symbol not found: routes.User" in err

    code, out, _ = _query(capsys, str(repo), "def", "routes.user", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip() == "app/routes.py:9 function app.routes.user"

    code, out, err = _query(capsys, str(repo), "refs", "routes.User", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "symbol not found: routes.User" in err

    for subcommand in ("entrypoints", "module-summary"):
        args = (
            ("entrypoints", "--module", "App")
            if subcommand == "entrypoints"
            else ("module-summary", "App")
        )
        code, out, err = _query(capsys, str(repo), *args, "--cache-dir", str(cache))
        assert code == EXIT_ERROR
        assert out == ""
        assert "module not found: App" in err

    code, out, _ = _query(
        capsys, str(repo), "entrypoints", "--module", "app", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert "app.routes.user" in out

    code, out, _ = _query(
        capsys, str(repo), "module-summary", "app.routes", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert out.startswith("# module app.routes ")


def test_units_query_reports_tier_reason_and_message(tmp_path: Path, capsys):
    from arch_indexer.config import RepoCachePaths
    from arch_indexer.store import IndexStore

    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    paths.ensure_dirs()
    with IndexStore(paths.index_db) as store:
        store.insert_unit_record(
            unit_id="java:module-a",
            language="java",
            tier="tree-sitter",
            files_count=12,
            fallback_reason="build_failure",
            message="[ERROR] RequireMavenVersion 3.8.7 not in [3.9.0,4.0.0)",
        )
        store.insert_unit_record(
            unit_id="java:module-b",
            language="java",
            tier="scip",
            files_count=3,
        )

    code, out, err = _query(capsys, str(repo), "units", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert err == ""
    assert out.splitlines() == [
        "java:module-a 12 files [tree-sitter: build_failure] — "
        "[ERROR] RequireMavenVersion 3.8.7 not in [3.9.0,4.0.0)",
        "java:module-b 3 files [scip]",
    ]

    code, out, _ = _query(capsys, str(repo), "units", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["count"] == 2
    assert payload["units"][0] == {
        "unit_id": "java:module-a",
        "language": "java",
        "tier": "tree-sitter",
        "files_count": 12,
        "fallback_reason": "build_failure",
        "message": "[ERROR] RequireMavenVersion 3.8.7 not in [3.9.0,4.0.0)",
    }
    assert payload["units"][1]["fallback_reason"] is None


def _seed_budget_fixture(
    tmp_path: Path,
    *,
    num_files: int = 3,
    num_entrypoints: int = 3,
) -> tuple[Path, Path]:
    from arch_indexer.config import RepoCachePaths

    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    cache = tmp_path / "cache"
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache)
    paths.ensure_dirs()

    files = []
    symbols = []
    for idx in range(num_files):
        rel = f"app/file_{idx:02d}.py"
        files.append(
            {
                "path": rel,
                "language": "python",
                "sha256": f"{idx:064x}",
                "line_count": (idx + 1) * 10,
                "module": "app",
                "tier": "tree-sitter",
            }
        )
        symbols.append(
            {
                "fqname": f"app.file_{idx:02d}.func_{idx}",
                "name": f"func_{idx}",
                "kind": "function",
                "file_path": rel,
                "start_line": 1,
                "end_line": 5,
                "body_sha256": f"{idx:064x}",
            }
        )
        if idx % 2 == 0:
            symbols.append(
                {
                    "fqname": f"app.file_{idx:02d}.Cls_{idx}",
                    "name": f"Cls_{idx}",
                    "kind": "class",
                    "file_path": rel,
                    "start_line": 6,
                    "end_line": 10,
                    "body_sha256": f"{idx + 100:064x}",
                }
            )

    entrypoints = []
    kinds = ("http", "job", "event")
    for idx in range(num_entrypoints):
        rel = f"app/file_{idx % num_files:02d}.py"
        kind = kinds[idx % len(kinds)]
        if idx == 0:
            name, route, fqname = "create_order", "/items", "app.file_00.handle"
        elif idx == 1:
            name, route, fqname = "submit", "/ORDER/batch", "app.file_01.submit"
        elif idx == 2:
            name, route, fqname = "process", "/events", "app.file_02.order_handler"
        else:
            name = f"ep_{idx:02d}"
            route = f"/ep/{idx:02d}"
            fqname = f"app.file_{idx % num_files:02d}.ep_{idx:02d}"
        entrypoints.append(
            {
                "kind": kind,
                "name": name,
                "method": "POST" if kind == "http" else None,
                "route_or_trigger": route,
                "file_path": rel,
                "line": idx + 1,
                "symbol_fqname": fqname,
                "auth_symbols_json": "[]",
            }
        )

    with IndexStore(paths.index_db) as store:
        store.insert_files(files)
        store.insert_symbols(symbols)
        store.insert_entrypoints(entrypoints)
    return repo, cache


def test_entrypoints_limit_and_truncation_contract(tmp_path: Path, capsys):
    repo, cache = _seed_budget_fixture(tmp_path, num_files=3, num_entrypoints=3)

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--limit", "2", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["count"] == 3
    assert payload["returned"] == 2
    assert payload["limit"] == 2
    assert payload["truncated"] is True
    assert len(payload["entrypoints"]) == 2
    assert "Warning: showing 2 of 3 entrypoints; raise --limit or filter with --kind/--grep" in err

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--limit", "2", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert len(out.strip().splitlines()) == 2
    assert "Warning: showing 2 of 3 entrypoints; raise --limit or filter with --kind/--grep" in err

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--limit", "10", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["count"] == 3
    assert payload["returned"] == 3
    assert payload["truncated"] is False
    assert err == ""


def test_entrypoints_kind_and_grep_filters(tmp_path: Path, capsys):
    repo, cache = _seed_budget_fixture(tmp_path, num_files=4, num_entrypoints=4)

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--kind", "http", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert err == ""
    payload = _json(out)
    assert payload["count"] == 2
    assert {row["kind"] for row in payload["entrypoints"]} == {"http"}

    code, out, err = _query(
        capsys,
        str(repo),
        "entrypoints",
        "--kind",
        "http,event",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    assert err == ""
    payload = _json(out)
    assert payload["count"] == 3
    assert {row["kind"] for row in payload["entrypoints"]} == {"http", "event"}

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--grep", "ORDER", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert err == ""
    payload = _json(out)
    assert payload["count"] == 3
    assert [row["name"] for row in payload["entrypoints"]] == [
        "create_order",
        "submit",
        "process",
    ]

    code, out, err = _query(
        capsys, str(repo), "entrypoints", "--kind", "", "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert out == ""
    assert "--kind requires at least one entrypoint kind" in err


def test_module_summary_default_is_bounded_summary(tmp_path: Path, capsys):
    repo, cache = _seed_budget_fixture(tmp_path, num_files=25, num_entrypoints=25)

    code, out, err = _query(
        capsys, str(repo), "module-summary", "app", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert err == ""
    payload = _json(out)
    assert payload["section"] == "summary"
    assert payload["counts"] == {"files": 25, "symbols": 38, "entrypoints": 25}
    assert payload["symbols_by_kind"] == {"class": 13, "function": 25}
    assert "symbols" not in payload
    assert len(payload["files"]) == 20
    assert [f["line_count"] for f in payload["files"]] == sorted(
        [f["line_count"] for f in payload["files"]], reverse=True
    )
    assert payload["files"][0]["path"] == "app/file_24.py"
    assert len(payload["entrypoints"]) == 20

    code, out, err = _query(capsys, str(repo), "module-summary", "app", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert err == ""
    lines = out.strip().splitlines()
    assert lines[0] == "# module app files=25 symbols=38 entrypoints=25"
    assert lines[1] == "# symbols-by-kind class=13 function=25"
    assert not any(" function " in line or " class " in line for line in lines[2:])
    assert len(lines) == 42  # 2 header lines + 20 files + 20 entrypoints


def test_module_summary_section_and_limit(tmp_path: Path, capsys):
    repo, cache = _seed_budget_fixture(tmp_path, num_files=4, num_entrypoints=4)

    code, out, err = _query(
        capsys,
        str(repo),
        "module-summary",
        "app",
        "--section",
        "symbols",
        "--limit",
        "1",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["section"] == "symbols"
    assert payload["count"] == 6
    assert payload["returned"] == 1
    assert payload["limit"] == 1
    assert payload["truncated"] is True
    assert len(payload["symbols"]) == 1
    assert "Warning: showing 1 of 6 symbols; raise --limit to see more" in err

    code, out, err = _query(
        capsys,
        str(repo),
        "module-summary",
        "app",
        "--section",
        "files",
        "--limit",
        "2",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["count"] == 4
    assert payload["returned"] == 2
    assert payload["truncated"] is True
    assert [row["path"] for row in payload["files"]] == ["app/file_00.py", "app/file_01.py"]
    assert "Warning: showing 2 of 4 files; raise --limit to see more" in err

    code, out, err = _query(
        capsys,
        str(repo),
        "module-summary",
        "app",
        "--section",
        "entrypoints",
        "--limit",
        "2",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    assert len(out.strip().splitlines()) == 3  # header + 2 entrypoints
    assert "Warning: showing 2 of 4 entrypoints; raise --limit to see more" in err

    code, out, err = _query(
        capsys,
        str(repo),
        "module-summary",
        "app",
        "--section",
        "all",
        "--limit",
        "2",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    payload = _json(out)
    assert payload["section"] == "all"
    assert payload["counts"] == {"files": 4, "symbols": 6, "entrypoints": 4}
    assert payload["returned"] == {"files": 2, "symbols": 2, "entrypoints": 2}
    assert payload["limit"] == 2
    assert payload["truncated"] is True
    assert len(payload["files"]) == 2
    assert len(payload["symbols"]) == 2
    assert len(payload["entrypoints"]) == 2
    assert "Warning: showing 2 of 4 files; raise --limit to see more" in err
    assert "Warning: showing 2 of 6 symbols; raise --limit to see more" in err
    assert "Warning: showing 2 of 4 entrypoints; raise --limit to see more" in err

    code, out, err = _query(
        capsys,
        str(repo),
        "module-summary",
        "app",
        "--section",
        "all",
        "--limit",
        "100000",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    assert err == ""
    payload = _json(out)
    assert payload["truncated"] is False
    assert payload["returned"] == {"files": 4, "symbols": 6, "entrypoints": 4}


def test_query_discovers_ancestor_index_from_subdirectory(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    subdir = repo / "app"
    code, out, err = _query(capsys, str(subdir), "def", "create_order", "--cache-dir", str(cache))

    assert code == EXIT_OK
    assert out.strip() == "app/service.py:5 function app.service.create_order"
    assert f"Note: using index of {repo.resolve()} (queried from {subdir.resolve()})" in err


def test_query_optional_repo_from_subdirectory_and_root(tmp_path: Path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    _write_fixture(repo)
    cache = tmp_path / "cache"
    _index(repo, cache, capsys)

    monkeypatch.chdir(repo / "app")
    code, out, err = _query(capsys, "def", "create_order", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip() == "app/service.py:5 function app.service.create_order"
    assert f"Note: using index of {repo.resolve()}" in err

    monkeypatch.chdir(repo)
    code_omitted, out_omitted, err_omitted = _query(
        capsys, "refs", "create_order", "--cache-dir", str(cache)
    )
    code_dot, out_dot, err_dot = _query(
        capsys, ".", "refs", "create_order", "--cache-dir", str(cache)
    )
    assert code_omitted == EXIT_OK
    assert code_dot == EXIT_OK
    assert out_omitted == out_dot
    assert err_omitted == ""
    assert err_dot == ""


def test_query_unindexed_git_subdir_advises_git_root_without_creating_cache(tmp_path: Path, capsys):
    repo = tmp_path / "git-repo"
    subdir = repo / "backend" / "sub"
    subdir.mkdir(parents=True)
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    cache = tmp_path / "cache"

    code, out, err = _query(capsys, str(subdir), "def", "anything", "--cache-dir", str(cache))

    assert code == EXIT_ERROR
    assert out == ""
    assert "no index found" in err
    assert f"run 'arch-indexer index {repo.resolve()}' from the repository root" in err
    assert f"index {subdir}" not in err
    assert not (cache / "repos").exists()


def test_query_file_symbols_rebases_cwd_relative_after_root_relative(
    tmp_path: Path, monkeypatch, capsys
):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "service.py").write_text("def root_fn():\n    return 1\n", encoding="utf-8")
    (repo / "app" / "service.py").write_text("def sub_fn():\n    return 2\n", encoding="utf-8")
    (repo / "app" / "only_sub.py").write_text("def nested_fn():\n    return 3\n", encoding="utf-8")
    cache = tmp_path / "cache"

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_files(
            [
                {
                    "path": "service.py",
                    "language": "python",
                    "sha256": "a" * 64,
                    "line_count": 2,
                    "module": "service",
                    "tier": "tree-sitter",
                },
                {
                    "path": "app/service.py",
                    "language": "python",
                    "sha256": "b" * 64,
                    "line_count": 2,
                    "module": "app.service",
                    "tier": "tree-sitter",
                },
                {
                    "path": "app/only_sub.py",
                    "language": "python",
                    "sha256": "c" * 64,
                    "line_count": 2,
                    "module": "app.only_sub",
                    "tier": "tree-sitter",
                },
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": "service.root_fn",
                    "name": "root_fn",
                    "kind": "function",
                    "file_path": "service.py",
                    "start_line": 1,
                    "end_line": 2,
                    "body_sha256": "1" * 64,
                },
                {
                    "fqname": "app.service.sub_fn",
                    "name": "sub_fn",
                    "kind": "function",
                    "file_path": "app/service.py",
                    "start_line": 1,
                    "end_line": 2,
                    "body_sha256": "2" * 64,
                },
                {
                    "fqname": "app.only_sub.nested_fn",
                    "name": "nested_fn",
                    "kind": "function",
                    "file_path": "app/only_sub.py",
                    "start_line": 1,
                    "end_line": 2,
                    "body_sha256": "3" * 64,
                },
            ]
        )

    monkeypatch.chdir(repo / "app")

    # Root-relative is tried first when both root-relative and cwd-relative exist.
    code, out, _ = _query(capsys, "file-symbols", "service.py", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip() == "service.py:1 function service.root_fn"

    # Explicit root-relative path works from the subdirectory.
    code, out, _ = _query(capsys, "file-symbols", "app/service.py", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip() == "app/service.py:1 function app.service.sub_fn"

    # Cwd-relative path is re-based to the resolved repo root when root-relative misses.
    code, out, _ = _query(capsys, "file-symbols", "only_sub.py", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert out.strip() == "app/only_sub.py:1 function app.only_sub.nested_fn"

    # Missing file keeps the original requested path in the error.
    code, out, err = _query(capsys, "file-symbols", "missing.py", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "file not indexed: missing.py" in err


def _seed_symbol_resolution_repo(repo: Path, cache: Path) -> None:
    """Create a synthetic repo/index covering aliases, file:line, ambiguity, and overrides."""
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "svc.py").write_text(
        "class Svc:\n    def submit(self, req):\n        return req\n",
        encoding="utf-8",
    )
    (repo / "src" / "other.py").write_text(
        "class Other:\n    def submit(self, req):\n        return req\n",
        encoding="utf-8",
    )
    (repo / "src" / "caller.py").write_text(
        "def run_calls():\n    Svc().submit(1)\n    Other().submit(2)\n    Port().run()\n",
        encoding="utf-8",
    )
    (repo / "src" / "port.py").write_text(
        "class Port:\n    def run(self):\n        pass\n\n"
        "class Impl(Port):\n    def run(self):\n        return 1\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "test_port.py").write_text(
        "def test_port():\n    Port().run()\n",
        encoding="utf-8",
    )

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "src/svc.py",
                    "language": "python",
                    "sha256": "f1",
                    "line_count": 3,
                    "module": "pkg",
                    "tier": "scip",
                },
                {
                    "path": "src/other.py",
                    "language": "python",
                    "sha256": "f2",
                    "line_count": 3,
                    "module": "a",
                    "tier": "scip",
                },
                {
                    "path": "src/caller.py",
                    "language": "python",
                    "sha256": "f3",
                    "line_count": 4,
                    "module": "pkg",
                    "tier": "scip",
                },
                {
                    "path": "src/port.py",
                    "language": "python",
                    "sha256": "f4",
                    "line_count": 7,
                    "module": "pkg",
                    "tier": "scip",
                },
                {
                    "path": "tests/test_port.py",
                    "language": "python",
                    "sha256": "f5",
                    "line_count": 2,
                    "module": "tests",
                    "tier": "scip",
                },
            ],
            symbols=[
                {
                    "fqname": "pkg.Svc",
                    "name": "Svc",
                    "kind": "class",
                    "file_path": "src/svc.py",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "pkg.Svc.submit",
                    "name": "submit",
                    "kind": "method",
                    "file_path": "src/svc.py",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "s2",
                },
                {
                    "fqname": "a.Other",
                    "name": "Other",
                    "kind": "class",
                    "file_path": "src/other.py",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "a.Other.submit",
                    "name": "submit",
                    "kind": "method",
                    "file_path": "src/other.py",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "s4",
                },
                {
                    "fqname": "pkg.Port",
                    "name": "Port",
                    "kind": "class",
                    "file_path": "src/port.py",
                    "start_line": 1,
                    "end_line": 3,
                    "body_sha256": "s5",
                },
                {
                    "fqname": "pkg.Port.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/port.py",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "s6",
                },
                {
                    "fqname": "pkg.Impl",
                    "name": "Impl",
                    "kind": "class",
                    "file_path": "src/port.py",
                    "start_line": 5,
                    "end_line": 7,
                    "body_sha256": "s7",
                },
                {
                    "fqname": "pkg.Impl.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/port.py",
                    "start_line": 6,
                    "end_line": 7,
                    "body_sha256": "s8",
                },
            ],
            references=[
                {
                    "symbol_fqname": "pkg.Svc.submit",
                    "file_path": "src/caller.py",
                    "line": 2,
                    "col": 10,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "a.Other.submit",
                    "file_path": "src/caller.py",
                    "line": 3,
                    "col": 12,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "pkg.Port.run",
                    "file_path": "src/caller.py",
                    "line": 4,
                    "col": 11,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "pkg.Port.run",
                    "file_path": "tests/test_port.py",
                    "line": 2,
                    "col": 11,
                    "ref_kind": "call",
                },
            ],
            symbol_relations=[
                {
                    "source_fqname": "pkg.Impl",
                    "target_fqname": "pkg.Port",
                    "kind": "implements",
                    "file_path": "src/port.py",
                    "line": 5,
                    "tier": "scip",
                },
                {
                    "source_fqname": "pkg.Impl.run",
                    "target_fqname": "pkg.Port.run",
                    "kind": "overrides",
                    "file_path": "src/port.py",
                    "line": 6,
                    "tier": "scip",
                },
            ],
        )


def test_symbol_resolution_normalises_aliases_and_signature(tmp_path: Path, capsys):
    """WP-01 test 1: #, ::, trailing (args), fqname and Owner.member match identically."""
    from arch_indexer.query import _open_index, resolve_symbol

    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_symbol_resolution_repo(repo, cache)

    spellings = [
        "Svc#submit",
        "Svc::submit",
        "Svc.submit(Req)",
        "pkg.Svc.submit",
        "Svc.submit",
    ]
    ref_outputs = []
    def_outputs = []
    for spelling in spellings:
        code, out, err = _query(capsys, str(repo), "refs", spelling, "--cache-dir", str(cache))
        assert code == EXIT_OK, err
        assert err == ""
        ref_outputs.append(out)

        code, out, err = _query(capsys, str(repo), "def", spelling, "--cache-dir", str(cache))
        assert code == EXIT_OK, err
        assert err == ""
        def_outputs.append(out)

    assert ref_outputs == ["src/caller.py:2 call pkg.Svc.submit <- ?\n"] * len(spellings)
    assert def_outputs == ["src/svc.py:2 method pkg.Svc.submit\n"] * len(spellings)

    conn, _resolved_root = _open_index(repo, cache)
    try:
        res = resolve_symbol(conn, "Svc.submit(Req)")
        assert res.normalised == "Svc.submit"
        assert res.signature_hint == "(Req)"
        assert res.fqnames == ["pkg.Svc.submit"]
    finally:
        conn.close()


def test_symbol_resolution_file_line_picks_innermost_enclosing_symbol(tmp_path: Path, capsys):
    """WP-01 test 2: path/to/File.ext:LINE resolves to innermost function/method/class."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_symbol_resolution_repo(repo, cache)

    for action, expected in [
        ("refs", "src/caller.py:2 call pkg.Svc.submit <- ?\n"),
        ("def", "src/svc.py:2 method pkg.Svc.submit\n"),
    ]:
        code, out, err = _query(
            capsys, str(repo), action, "src/svc.py:3", "--cache-dir", str(cache)
        )
        assert code == EXIT_OK, err
        assert err == ""
        assert out == expected

    # Line on class header outside any method resolves to the enclosing class.
    code, out, err = _query(capsys, str(repo), "def", "src/svc.py:1", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out == "src/svc.py:1 class pkg.Svc\n"

    # Unindexed line misses cleanly with exit 1.
    code, out, err = _query(capsys, str(repo), "refs", "src/svc.py:99", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "symbol not found: src/svc.py:99 (normalised: src/svc.py:99)" in err


def test_symbol_miss_suggests_ranked_candidates_and_json_error(tmp_path: Path, capsys):
    """WP-01 test 3: miss exits 1 with normalised form and ranked Did you mean candidates."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_symbol_resolution_repo(repo, cache)

    for action in ("refs", "def"):
        code, out, err = _query(capsys, str(repo), action, "Svc.submt", "--cache-dir", str(cache))
        assert code == EXIT_ERROR
        assert out == ""
        lines = err.splitlines()
        assert lines[0] == "Error: symbol not found: Svc.submt (normalised: Svc.submt)"
        assert lines[1] == "Did you mean:"
        assert lines[2] == "  pkg.Svc.submit  (src/svc.py:2)"
        assert lines[3] == "  a.Other.submit  (src/other.py:2)"

    # JSON miss prints structured error on stdout and exits 1.
    code, out, err = _query(
        capsys, str(repo), "refs", "Svc#submt(Req)", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert err == ""
    payload = _json(out)
    assert payload["error"] == "symbol_not_found"
    assert payload["query"] == "Svc#submt(Req)"
    assert payload["normalised"] == "Svc.submt"
    assert payload["suggestions"][0] == {
        "fqname": "pkg.Svc.submit",
        "file_path": "src/svc.py",
        "line": 2,
    }

    # Case-insensitive exact name ranks ahead of suffix, which ranks ahead of edit distance <= 2.
    code, out, err = _query(capsys, str(repo), "def", "svc.submit", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert "  pkg.Svc.submit  (src/svc.py:2)" in err


def test_ambiguous_bare_name_prints_header_grouped_rows_and_json_symbols(tmp_path: Path, capsys):
    """WP-01 test 4: bare name matching multiple owners prints grouping header and JSON metadata."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_symbol_resolution_repo(repo, cache)

    code, out, err = _query(capsys, str(repo), "refs", "submit", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert err == ""
    assert out.splitlines() == [
        "# 2 refs across 2 symbols named submit; narrow with Owner.submit",
        "src/caller.py:3 call a.Other.submit <- ?",
        "src/caller.py:2 call pkg.Svc.submit <- ?",
    ]

    code, out, err = _query(
        capsys, str(repo), "refs", "submit", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["ambiguous"] is True
    assert payload["count"] == 2
    assert payload["symbols"] == [
        {"fqname": "a.Other.submit", "count": 1},
        {"fqname": "pkg.Svc.submit", "count": 1},
    ]


def test_zero_refs_on_override_points_to_interface_target(tmp_path: Path, capsys):
    """WP-01 test 5: 0-ref override explains supertype refs via overrides and implements."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_symbol_resolution_repo(repo, cache)

    code, out, err = _query(capsys, str(repo), "refs", "Impl.run", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert err == ""
    assert out.splitlines() == [
        "# 0 references to pkg.Impl.run",
        "# overrides pkg.Port.run (1 references) — query refs pkg.Port.run to see callers",
    ]

    code, out, err = _query(
        capsys, str(repo), "refs", "Impl.run", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["count"] == 0
    assert payload["references"] == []
    assert payload["via"] == [
        {"fqname": "pkg.Port.run", "count": 1, "relation": "overrides"},
    ]

    # --include-tests widens the via target reference count accordingly.
    code, out, err = _query(
        capsys,
        str(repo),
        "refs",
        "Impl.run",
        "--include-tests",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK, err
    assert _json(out)["via"] == [
        {"fqname": "pkg.Port.run", "count": 2, "relation": "overrides"},
    ]

    # Owner implements/extends relation works even when Tier 2 lacks method-level overrides rows.
    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.conn.execute("DELETE FROM symbol_relations WHERE kind = 'overrides'")
        store.conn.commit()

    code, out, err = _query(
        capsys, str(repo), "refs", "Impl.run", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert _json(out)["via"] == [
        {"fqname": "pkg.Port.run", "count": 1, "relation": "implements"},
    ]


def test_zero_refs_without_override_still_reports_the_count(tmp_path: Path, capsys):
    """WP-01 behaviour 4: a zero-reference result is stated even with no via target."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_symbol_resolution_repo(repo, cache)

    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.Svc", "--no-members", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert err == ""
    assert out == "# 0 references to pkg.Svc\n"

    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.Svc", "--no-members", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["count"] == 0
    assert payload["references"] == []

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            references=[
                {
                    "symbol_fqname": "ext.Helper.ping",
                    "file_path": "tests/test_port.py",
                    "line": 2,
                    "col": 1,
                    "ref_kind": "call",
                }
            ]
        )

    code, out, err = _query(capsys, str(repo), "refs", "ext.Helper.ping", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert err == ""
    assert out == "# 0 references to ext.Helper.ping\n"

    code, out, err = _query(
        capsys,
        str(repo),
        "refs",
        "ext.Helper.ping",
        "--include-tests",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK, err
    assert out == "tests/test_port.py:2 call ext.Helper.ping <- ?\n"


def test_overloads_sharing_fqname_are_not_ambiguous_and_external_refs_resolve(
    tmp_path: Path, capsys
):
    """Overloaded definitions sharing an fqname stay unambiguous; external refs work for refs."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "exec.py").write_text(
        "class Exec:\n    def submit(self, a):\n        pass\n", encoding="utf-8"
    )
    (repo / "src" / "use.py").write_text(
        "Exec().submit(1)\nexternal.pkg.ping()\n", encoding="utf-8"
    )

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "src/exec.py",
                    "language": "python",
                    "sha256": "e1",
                    "line_count": 3,
                    "module": "pkg",
                    "tier": "scip",
                },
                {
                    "path": "src/use.py",
                    "language": "python",
                    "sha256": "e2",
                    "line_count": 2,
                    "module": "pkg",
                    "tier": "scip",
                },
            ],
            symbols=[
                {
                    "fqname": "pkg.Exec.submit",
                    "name": "submit",
                    "kind": "method",
                    "file_path": "src/exec.py",
                    "start_line": 2,
                    "end_line": 2,
                    "body_sha256": "o1",
                },
                {
                    "fqname": "pkg.Exec.submit",
                    "name": "submit",
                    "kind": "method",
                    "file_path": "src/exec.py",
                    "start_line": 3,
                    "end_line": 3,
                    "body_sha256": "o2",
                },
            ],
            references=[
                {
                    "symbol_fqname": "pkg.Exec.submit",
                    "file_path": "src/use.py",
                    "line": 1,
                    "col": 7,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "external.pkg.ping",
                    "file_path": "src/use.py",
                    "line": 2,
                    "col": 13,
                    "ref_kind": "call",
                },
            ],
        )

    code, out, err = _query(
        capsys, str(repo), "refs", "submit", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert "ambiguous" not in payload
    assert payload["count"] == 1

    code, out, err = _query(capsys, str(repo), "refs", "ping", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out == "src/use.py:2 call external.pkg.ping <- ?\n"

    code, out, err = _query(capsys, str(repo), "def", "ping", "--cache-dir", str(cache))
    assert code == EXIT_ERROR
    assert out == ""
    assert "symbol not found: ping (normalised: ping)" in err


def test_refs_falls_back_to_receiver_keyed_tier2_calls(tmp_path: Path, capsys):
    """Tier-2 stores instance calls by receiver text; refs must still report those call sites."""
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "svc.py").write_text(
        "class Svc:\n"
        "    def submit(self, req):\n"
        "        return req\n"
        "\n"
        "    def cancel(self):\n"
        "        return None\n"
        "\n"
        "\n"
        "def run_via_var():\n"
        "    svc = Svc()\n"
        "    svc.submit(1)\n",
        encoding="utf-8",
    )
    (repo / "app" / "main.py").write_text(
        "def boot():\n    Svc().submit(3)\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "app/svc.py",
                    "language": "python",
                    "sha256": "r1",
                    "line_count": 12,
                    "module": "app.svc",
                    "tier": "tree-sitter",
                },
                {
                    "path": "app/main.py",
                    "language": "python",
                    "sha256": "r2",
                    "line_count": 2,
                    "module": "app.main",
                    "tier": "tree-sitter",
                },
            ],
            symbols=[
                {
                    "fqname": "app.svc.Svc",
                    "name": "Svc",
                    "kind": "class",
                    "file_path": "app/svc.py",
                    "start_line": 1,
                    "end_line": 6,
                    "body_sha256": "t1",
                },
                {
                    "fqname": "app.svc.Svc.submit",
                    "name": "submit",
                    "kind": "method",
                    "file_path": "app/svc.py",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "t2",
                },
                {
                    "fqname": "app.svc.Svc.cancel",
                    "name": "cancel",
                    "kind": "method",
                    "file_path": "app/svc.py",
                    "start_line": 5,
                    "end_line": 6,
                    "body_sha256": "t3",
                },
            ],
            references=[
                {
                    "symbol_fqname": "Svc().submit",
                    "file_path": "app/main.py",
                    "line": 2,
                    "col": 4,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "svc.submit",
                    "file_path": "app/svc.py",
                    "line": 11,
                    "col": 4,
                    "ref_kind": "call",
                },
            ],
        )

    expected_rows = [
        "# matched by name (receiver unresolved in Tier-2 index)",
        "app/main.py:2 call Svc().submit <- ?",
        "app/svc.py:11 call svc.submit <- ?",
    ]
    for spelling in ("submit", "Svc.submit", "app.svc.Svc.submit"):
        code, out, err = _query(capsys, str(repo), "refs", spelling, "--cache-dir", str(cache))
        assert code == EXIT_OK, err
        assert err == ""
        assert out.splitlines() == expected_rows

    code, out, err = _query(
        capsys, str(repo), "refs", "Svc.submit", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["count"] == 2
    assert payload["match"] == "name"
    assert payload["references"] == [
        {
            "symbol_fqname": "Svc().submit",
            "file_path": "app/main.py",
            "line": 2,
            "col": 4,
            "ref_kind": "call",
            "match": "name",
            "caller": None,
        },
        {
            "symbol_fqname": "svc.submit",
            "file_path": "app/svc.py",
            "line": 11,
            "col": 4,
            "ref_kind": "call",
            "match": "name",
            "caller": None,
        },
    ]

    code, out, err = _query(capsys, str(repo), "refs", "cancel", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out == "# 0 references to app.svc.Svc.cancel\n"


def _seed_same_name_receiver_repo(repo: Path, cache: Path) -> None:
    """Tier-2 Python index where same-named methods are called via self/abbreviated receivers."""
    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "app/named.py",
                    "language": "python",
                    "sha256": "n1",
                    "line_count": 40,
                    "module": "app.named",
                    "tier": "tree-sitter",
                },
            ],
            symbols=[
                {
                    "fqname": "app.named.Runner",
                    "name": "Runner",
                    "kind": "class",
                    "file_path": "app/named.py",
                    "start_line": 1,
                    "end_line": 6,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "app.named.Runner.execute",
                    "name": "execute",
                    "kind": "method",
                    "file_path": "app/named.py",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "s2",
                },
                {
                    "fqname": "app.named.Worker",
                    "name": "Worker",
                    "kind": "class",
                    "file_path": "app/named.py",
                    "start_line": 8,
                    "end_line": 20,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "app.named.Worker.execute",
                    "name": "execute",
                    "kind": "method",
                    "file_path": "app/named.py",
                    "start_line": 12,
                    "end_line": 14,
                    "body_sha256": "s4",
                },
                {
                    "fqname": "app.named.Delta",
                    "name": "Delta",
                    "kind": "class",
                    "file_path": "app/named.py",
                    "start_line": 22,
                    "end_line": 28,
                    "body_sha256": "s5",
                },
                {
                    "fqname": "app.named.Delta.paint",
                    "name": "paint",
                    "kind": "method",
                    "file_path": "app/named.py",
                    "start_line": 23,
                    "end_line": 24,
                    "body_sha256": "s6",
                },
                {
                    "fqname": "app.named.Gamma",
                    "name": "Gamma",
                    "kind": "class",
                    "file_path": "app/named.py",
                    "start_line": 30,
                    "end_line": 36,
                    "body_sha256": "s7",
                },
                {
                    "fqname": "app.named.Gamma.paint",
                    "name": "paint",
                    "kind": "method",
                    "file_path": "app/named.py",
                    "start_line": 31,
                    "end_line": 32,
                    "body_sha256": "s8",
                },
            ],
            references=[
                {
                    "symbol_fqname": "self.execute",
                    "file_path": "app/named.py",
                    "line": 39,
                    "col": 8,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "d.paint",
                    "file_path": "app/named.py",
                    "line": 31,
                    "col": 4,
                    "ref_kind": "call",
                },
            ],
        )


def test_refs_bare_same_named_methods_keep_self_and_abbreviated_receivers(tmp_path: Path, capsys):
    """A bare ambiguous method name still reports Tier-2 calls made via self or a variable."""
    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    _seed_same_name_receiver_repo(repo, cache)

    code, out, err = _query(capsys, str(repo), "refs", "execute", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "# matched by name (receiver unresolved in Tier-2 index)",
        "# 1 refs across 2 symbols named execute; narrow with Owner.execute",
        "app/named.py:39 call self.execute <- ?",
    ]

    code, out, err = _query(capsys, str(repo), "refs", "paint", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "# matched by name (receiver unresolved in Tier-2 index)",
        "# 1 refs across 2 symbols named paint; narrow with Owner.paint",
        "app/named.py:31 call d.paint <- app.named.Gamma.paint",
    ]

    # A qualified spelling names one owner; a self receiver does not prove it is that owner.
    code, out, err = _query(capsys, str(repo), "refs", "Worker.execute", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out == "# 0 references to app.named.Worker.execute\n"


def test_ambiguous_bare_name_with_receiver_fallback_counts_only_defined_symbols(
    tmp_path: Path, capsys
):
    """Ambiguity metadata lists definitions, not the receiver-text keys used as row groups."""
    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "app/named.py",
                    "language": "python",
                    "sha256": "n2",
                    "line_count": 20,
                    "module": "app.named",
                    "tier": "tree-sitter",
                },
            ],
            symbols=[
                {
                    "fqname": "app.named.Alpha",
                    "name": "Alpha",
                    "kind": "class",
                    "file_path": "app/named.py",
                    "start_line": 1,
                    "end_line": 6,
                    "body_sha256": "a1",
                },
                {
                    "fqname": "app.named.Alpha.render",
                    "name": "render",
                    "kind": "method",
                    "file_path": "app/named.py",
                    "start_line": 2,
                    "end_line": 3,
                    "body_sha256": "a2",
                },
                {
                    "fqname": "app.named.Beta",
                    "name": "Beta",
                    "kind": "class",
                    "file_path": "app/named.py",
                    "start_line": 8,
                    "end_line": 18,
                    "body_sha256": "b1",
                },
                {
                    "fqname": "app.named.Beta.render",
                    "name": "render",
                    "kind": "method",
                    "file_path": "app/named.py",
                    "start_line": 9,
                    "end_line": 10,
                    "body_sha256": "b2",
                },
            ],
            references=[
                {
                    "symbol_fqname": "beta.render",
                    "file_path": "app/named.py",
                    "line": 16,
                    "col": 8,
                    "ref_kind": "call",
                },
            ],
        )

    code, out, err = _query(capsys, str(repo), "refs", "render", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "# matched by name (receiver unresolved in Tier-2 index)",
        "# 1 refs across 2 symbols named render; narrow with Owner.render",
        "app/named.py:16 call beta.render <- app.named.Beta",
    ]

    code, out, err = _query(
        capsys, str(repo), "refs", "render", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["ambiguous"] is True
    assert payload["count"] == 1
    assert payload["match"] == "name"
    assert payload["symbols"] == [
        {"fqname": "app.named.Alpha.render", "count": 0},
        {"fqname": "app.named.Beta.render", "count": 1},
    ]

    # A qualified spelling that does not own the receiver-keyed call stays honest about zero.
    code, out, err = _query(capsys, str(repo), "refs", "Alpha.render", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out == "# 0 references to app.named.Alpha.render\n"


def _seed_wp07_repo(repo: Path, cache: Path) -> None:
    """Seed a synthetic index exercising caller, --kind, class members, and --via-dispatch."""
    (repo / "src").mkdir(parents=True)
    for name in ("a.py", "b.py", "p.py", "c.py"):
        (repo / "src" / name).write_text("# placeholder\n", encoding="utf-8")

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "src/a.py",
                    "language": "python",
                    "sha256": "w1",
                    "line_count": 30,
                    "module": "pkg.a",
                    "tier": "scip",
                },
                {
                    "path": "src/b.py",
                    "language": "python",
                    "sha256": "w2",
                    "line_count": 20,
                    "module": "pkg.b",
                    "tier": "scip",
                },
                {
                    "path": "src/p.py",
                    "language": "python",
                    "sha256": "w3",
                    "line_count": 20,
                    "module": "pkg.p",
                    "tier": "scip",
                },
                {
                    "path": "src/c.py",
                    "language": "python",
                    "sha256": "w4",
                    "line_count": 20,
                    "module": "pkg.c",
                    "tier": "scip",
                },
            ],
            symbols=[
                {
                    "fqname": "pkg.A",
                    "name": "A",
                    "kind": "class",
                    "file_path": "src/a.py",
                    "start_line": 4,
                    "end_line": 20,
                    "body_sha256": "s1",
                },
                {
                    "fqname": "pkg.A.run",
                    "name": "run",
                    "kind": "method",
                    "file_path": "src/a.py",
                    "start_line": 8,
                    "end_line": 14,
                    "body_sha256": "s2",
                },
                {
                    "fqname": "pkg.B",
                    "name": "B",
                    "kind": "class",
                    "file_path": "src/b.py",
                    "start_line": 1,
                    "end_line": 15,
                    "body_sha256": "s3",
                },
                {
                    "fqname": "pkg.B.go",
                    "name": "go",
                    "kind": "method",
                    "file_path": "src/b.py",
                    "start_line": 2,
                    "end_line": 5,
                    "body_sha256": "s4",
                },
                {
                    "fqname": "pkg.B.stop",
                    "name": "stop",
                    "kind": "method",
                    "file_path": "src/b.py",
                    "start_line": 7,
                    "end_line": 10,
                    "body_sha256": "s5",
                },
                {
                    "fqname": "pkg.P",
                    "name": "P",
                    "kind": "interface",
                    "file_path": "src/p.py",
                    "start_line": 1,
                    "end_line": 4,
                    "body_sha256": "s6",
                },
                {
                    "fqname": "pkg.P.m",
                    "name": "m",
                    "kind": "method",
                    "file_path": "src/p.py",
                    "start_line": 2,
                    "end_line": 4,
                    "body_sha256": "s7",
                },
                {
                    "fqname": "pkg.I",
                    "name": "I",
                    "kind": "class",
                    "file_path": "src/p.py",
                    "start_line": 6,
                    "end_line": 12,
                    "body_sha256": "s8",
                },
                {
                    "fqname": "pkg.I.m",
                    "name": "m",
                    "kind": "method",
                    "file_path": "src/p.py",
                    "start_line": 7,
                    "end_line": 10,
                    "body_sha256": "s9",
                },
                {
                    "fqname": "pkg.C",
                    "name": "C",
                    "kind": "class",
                    "file_path": "src/c.py",
                    "start_line": 1,
                    "end_line": 15,
                    "body_sha256": "s10",
                },
                {
                    "fqname": "pkg.C.call_port",
                    "name": "call_port",
                    "kind": "method",
                    "file_path": "src/c.py",
                    "start_line": 3,
                    "end_line": 8,
                    "body_sha256": "s11",
                },
            ],
            references=[
                {
                    "symbol_fqname": "pkg.B",
                    "file_path": "src/a.py",
                    "line": 1,
                    "col": 1,
                    "ref_kind": "import",
                },
                {
                    "symbol_fqname": "pkg.B",
                    "file_path": "src/a.py",
                    "line": 5,
                    "col": 10,
                    "ref_kind": "read",
                },
                {
                    "symbol_fqname": "pkg.B.go",
                    "file_path": "src/a.py",
                    "line": 10,
                    "col": 4,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "pkg.B.stop",
                    "file_path": "src/a.py",
                    "line": 12,
                    "col": 4,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "pkg.B.go",
                    "file_path": "src/a.py",
                    "line": 26,
                    "col": 4,
                    "ref_kind": "call",
                },
                {
                    "symbol_fqname": "pkg.P.m",
                    "file_path": "src/c.py",
                    "line": 5,
                    "col": 4,
                    "ref_kind": "call",
                },
            ],
            symbol_relations=[
                {
                    "source_fqname": "pkg.I",
                    "target_fqname": "pkg.P",
                    "kind": "implements",
                    "file_path": "src/p.py",
                    "line": 6,
                    "tier": "scip",
                },
                {
                    "source_fqname": "pkg.I.m",
                    "target_fqname": "pkg.P.m",
                    "kind": "overrides",
                    "file_path": "src/p.py",
                    "line": 7,
                    "tier": "scip",
                },
            ],
        )
        store.replace_synthetic_symbols(
            [
                {
                    "fqname": "pkg.a.<module>",
                    "name": "<module>",
                    "kind": "module",
                    "file_path": "src/a.py",
                    "start_line": 1,
                    "start_col": 0,
                    "end_line": 30,
                    "end_col": None,
                },
                {
                    "fqname": "pkg.a.__main__",
                    "name": "__main__",
                    "kind": "block",
                    "file_path": "src/a.py",
                    "start_line": 24,
                    "start_col": 0,
                    "end_line": 28,
                    "end_col": None,
                },
            ]
        )


def test_refs_caller_column_and_synthetic_block_one_query_per_file(tmp_path: Path, capsys):
    """WP-07 test 1: refs rows carry innermost enclosing caller (or synthetic block / null)."""
    from arch_indexer.query import _open_index, query_refs

    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_wp07_repo(repo, cache)

    code, out, err = _query(capsys, str(repo), "refs", "B.go", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "src/a.py:10 call pkg.B.go <- pkg.A.run",
        "src/a.py:26 call pkg.B.go <- pkg.a.__main__",
    ]

    code, out, err = _query(capsys, str(repo), "refs", "B.go", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    payload = _json(out)
    assert [r["caller"] for r in payload["references"]] == ["pkg.A.run", "pkg.a.__main__"]

    # Class-level field read resolves to enclosing class, and top-level import resolves to None.
    code, out, err = _query(
        capsys,
        str(repo),
        "refs",
        "pkg.B",
        "--kind",
        "all",
        "--no-members",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "src/a.py:1 import pkg.B <- ?",
        "src/a.py:5 read pkg.B <- pkg.A",
    ]

    # Verify caller lookup executes at most one query per unique file, not one per row.
    conn, _root = _open_index(repo, cache)
    queries: list[str] = []
    conn.set_trace_callback(queries.append)
    try:
        rows, total = query_refs(conn, "pkg.B", kind="all")
        assert total == 5
        assert len(rows) == 5
    finally:
        conn.set_trace_callback(None)
        conn.close()
    caller_queries = [q for q in queries if "synthetic_symbols" in q and "file_path =" in q]
    assert len(caller_queries) == 1


def test_refs_kind_filter_default_excludes_import_and_all_includes_it(tmp_path: Path, capsys):
    """WP-07 test 2: default omits import; --kind all includes it; JSON echoes kinds."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_wp07_repo(repo, cache)

    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.B", "--no-members", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["kinds"] == ["call", "read", "type", "write"]
    assert payload["count"] == 1
    assert [r["ref_kind"] for r in payload["references"]] == ["read"]

    code, out, err = _query(
        capsys,
        str(repo),
        "refs",
        "pkg.B",
        "--kind",
        "all",
        "--no-members",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["kinds"] == ["call", "import", "read", "type", "write"]
    assert payload["count"] == 2
    assert [r["ref_kind"] for r in payload["references"]] == ["import", "read"]

    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.B", "--kind", "bogus", "--cache-dir", str(cache)
    )
    assert code == EXIT_ERROR
    assert out == ""
    assert "unknown --kind: bogus" in err


def test_refs_class_member_expansion_and_no_members(tmp_path: Path, capsys):
    """WP-07 test 3: class/interface --kind call expands member calls; --no-members disables it."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_wp07_repo(repo, cache)

    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.B", "--kind", "call", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "src/a.py:10 call pkg.B.go <- pkg.A.run [member: go]",
        "src/a.py:12 call pkg.B.stop <- pkg.A.run [member: stop]",
        "src/a.py:26 call pkg.B.go <- pkg.a.__main__ [member: go]",
    ]

    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.B", "--kind", "call", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["count"] == 3
    assert [r["member"] for r in payload["references"]] == ["go", "stop", "go"]
    assert all(r["ref_kind"] == "call" for r in payload["references"])

    # --no-members disables member expansion.
    code, out, err = _query(
        capsys,
        str(repo),
        "refs",
        "pkg.B",
        "--kind",
        "call",
        "--no-members",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK, err
    assert out == "# 0 references to pkg.B\n"

    # Interface symbols also expand member calls.
    code, out, err = _query(
        capsys, str(repo), "refs", "pkg.P", "--kind", "call", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "src/c.py:5 call pkg.P.m <- pkg.C.call_port [member: m]",
    ]


def test_refs_via_dispatch_includes_overridden_and_supertype_callers(tmp_path: Path, capsys):
    """WP-07 test 4: --via-dispatch returns overridden and supertype callers marked via."""
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _seed_wp07_repo(repo, cache)

    code, out, err = _query(
        capsys, str(repo), "refs", "I.m", "--via-dispatch", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "src/c.py:5 call pkg.P.m <- pkg.C.call_port [via: pkg.P.m]",
    ]

    code, out, err = _query(
        capsys, str(repo), "refs", "I.m", "--via-dispatch", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["count"] == 1
    assert payload["references"] == [
        {
            "symbol_fqname": "pkg.P.m",
            "file_path": "src/c.py",
            "line": 5,
            "col": 4,
            "ref_kind": "call",
            "via": "pkg.P.m",
            "caller": "pkg.C.call_port",
        }
    ]

    # Owner implements/extends relation still works when overrides rows are absent.
    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.conn.execute("DELETE FROM symbol_relations WHERE kind = 'overrides'")
        store.conn.commit()

    code, out, err = _query(
        capsys, str(repo), "refs", "I.m", "--via-dispatch", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    assert out.splitlines() == [
        "src/c.py:5 call pkg.P.m <- pkg.C.call_port [via: pkg.P.m]",
    ]


def test_flow_trace_route_block_with_local_variable_roots_at_block_not_variable(
    tmp_path: Path, capsys
) -> None:
    """Route-literal HTTP entrypoints root at their block synthetic symbol, not a local variable."""
    repo = tmp_path / "repo"
    repo.mkdir()
    cache = tmp_path / "cache"
    block_fq = "<block>:server/src/app.ts:10:15:DELETE:/api/accounts/:id"

    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        store.insert_unit_data(
            files=[
                {
                    "path": "server/src/app.ts",
                    "language": "typescript",
                    "sha256": "a1",
                    "line_count": 30,
                    "module": "server.src.app",
                    "tier": "tree-sitter",
                    "unit_id": "ts:server",
                    "ecosystem": "npm",
                },
                {
                    "path": "server/src/store.ts",
                    "language": "typescript",
                    "sha256": "s1",
                    "line_count": 10,
                    "module": "server.src.store",
                    "tier": "tree-sitter",
                    "unit_id": "ts:server",
                    "ecosystem": "npm",
                },
            ],
            symbols=[
                {
                    "fqname": "server.src.app.handleApi",
                    "name": "handleApi",
                    "kind": "function",
                    "file_path": "server/src/app.ts",
                    "start_line": 1,
                    "end_line": 30,
                    "body_sha256": "fn",
                },
                {
                    "fqname": "server.src.app.account3",
                    "name": "account3",
                    "kind": "variable",
                    "file_path": "server/src/app.ts",
                    "start_line": 10,
                    "end_line": 11,
                    "body_sha256": "var",
                },
                {
                    "fqname": "server.src.store.Store.deleteAccount",
                    "name": "deleteAccount",
                    "kind": "method",
                    "file_path": "server/src/store.ts",
                    "start_line": 2,
                    "end_line": 6,
                    "body_sha256": "del",
                },
            ],
            synthetic_symbols=[
                {
                    "fqname": block_fq,
                    "kind": "block",
                    "file_path": "server/src/app.ts",
                    "start_line": 10,
                    "end_line": 15,
                }
            ],
            references=[
                {
                    "symbol_fqname": "server.src.store.Store.deleteAccount",
                    "file_path": "server/src/app.ts",
                    "line": 11,
                    "col": 6,
                    "ref_kind": "call",
                }
            ],
            entrypoints=[
                {
                    "kind": "http",
                    "name": "DELETE /api/accounts/:id",
                    "method": "DELETE",
                    "route_or_trigger": "/api/accounts/:id",
                    "file_path": "server/src/app.ts",
                    "line": 10,
                    "symbol_fqname": None,
                }
            ],
        )

    code, out, err = _query(
        capsys, str(repo), "flow-trace", "1", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    payload = _json(out)
    assert payload["root_symbol"]["kind"] == "block"
    assert payload["root_symbol"]["fqname"] == block_fq
    assert [s["callee"] for s in payload["steps"]] == [
        block_fq,
        "server.src.store.Store.deleteAccount",
    ]

    code, out, err = _query(
        capsys, str(repo), "refs", "Store.deleteAccount", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK, err
    refs_payload = _json(out)
    assert refs_payload["references"][0]["caller"] == block_fq


def test_query_reach_and_refs_staleness_warning(tmp_path: Path, capsys):
    """T3.3: query reach/refs emit staleness warning when HEAD != created_at_commit."""
    import subprocess
    import time

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app" / "main.py").write_text(
        """\
def leaf():
    return 1


def main():
    return leaf()


if __name__ == "__main__":
    main()
""",
        encoding="utf-8",
    )

    def git(*args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    git("init")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    git("add", ".")
    git("commit", "-m", "initial")
    indexed_sha = git("rev-parse", "HEAD")

    cache = tmp_path / "cache"
    main(["index", str(repo), "--cache-dir", str(cache), "--offline"])
    capsys.readouterr()

    # Fresh index: no staleness warning.
    code, out, err = _query(capsys, str(repo), "refs", "leaf", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK, err
    assert "warnings" not in _json(out)

    # Make one scratch commit so HEAD differs from indexed commit.
    (repo / "README.md").write_text("scratch\n", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-m", "scratch")
    head_sha = git("rev-parse", "HEAD")
    assert head_sha != indexed_sha

    t0 = time.monotonic()
    code, out, err = _query(capsys, str(repo), "refs", "leaf", "--cache-dir", str(cache))
    assert time.monotonic() - t0 <= 2.0
    assert code == EXIT_OK
    assert indexed_sha in err and head_sha in err

    code, out, err = _query(capsys, str(repo), "refs", "leaf", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    refs_json = _json(out)
    assert any(indexed_sha in w and head_sha in w for w in refs_json.get("warnings", []))

    t1 = time.monotonic()
    code, out, err = _query(capsys, str(repo), "reach", "leaf", "--cache-dir", str(cache))
    assert time.monotonic() - t1 <= 2.0
    assert code == EXIT_OK
    assert indexed_sha in err and head_sha in err

    code, out, err = _query(capsys, str(repo), "reach", "leaf", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    reach_json = _json(out)
    assert any(indexed_sha in w and head_sha in w for w in reach_json.get("warnings", []))

    # An incremental re-index must record the commit it indexed, clearing the warning.
    reindex_code = main(["index", str(repo), "--cache-dir", str(cache), "--offline"])
    capsys.readouterr()
    assert reindex_code in (EXIT_OK, EXIT_DELTA_DETECTED)

    code, out, err = _query(capsys, str(repo), "refs", "leaf", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert "warnings" not in _json(out)

    code, out, err = _query(capsys, str(repo), "reach", "leaf", "--json", "--cache-dir", str(cache))
    assert code == EXIT_OK
    assert "warnings" not in _json(out)


def _seed_go_index(repo: Path, cache: Path, units: list[str], symbols: list[tuple[str, str]]):
    with IndexStore.from_repo(repo, cache_dir_override=cache) as store:
        for unit_id in units:
            store.insert_unit_record(
                unit_id=unit_id, language="go", tier="tree-sitter", files_count=1
            )
        store.insert_files(
            [
                {
                    "path": path,
                    "language": "go",
                    "sha256": "a" * 64,
                    "line_count": 20,
                    "module": fqname.rsplit(".", 2)[0],
                    "tier": "tree-sitter",
                }
                for fqname, path in symbols
            ]
        )
        store.insert_symbols(
            [
                {
                    "fqname": fqname,
                    "name": fqname.rsplit(".", 1)[1],
                    "kind": "method",
                    "file_path": path,
                    "start_line": 10,
                    "end_line": 18,
                    "body_sha256": fqname,
                }
                for fqname, path in symbols
            ]
        )


def test_go_mod_module_path_stripping_in_resolve_symbol(tmp_path: Path, capsys) -> None:
    """PR-W2-5: a go.mod-prefixed Go query resolves against an index in the default cache layout.

    Oracle: Go import paths are ``<go.mod module>/<dir relative to go.mod>`` (Go module spec),
    and the Go plugin stores fqnames by repo-relative directory, so the root-module query
    ``github.com/usememos/memos/server/router/api/v1.APIV1Service.CreateMemo`` names
    ``server.router.api.v1.APIV1Service.CreateMemo``.
    """
    repo = tmp_path / "memos"
    repo.mkdir()
    (repo / "go.mod").write_text("module github.com/usememos/memos\n\ngo 1.23\n", encoding="utf-8")
    cache = tmp_path / "cache"
    _seed_go_index(
        repo,
        cache,
        ["go:root"],
        [
            (
                "server.router.api.v1.APIV1Service.CreateMemo",
                "server/router/api/v1/memo_service.go",
            )
        ],
    )

    for spelling in (
        "github.com/usememos/memos/server/router/api/v1.APIV1Service.CreateMemo",
        "github.com/usememos/memos/server/router/api/v1.(*APIV1Service).CreateMemo",
    ):
        code, out, _ = _query(
            capsys, str(repo), "def", spelling, "--json", "--cache-dir", str(cache)
        )
        assert code == EXIT_OK, spelling
        assert [d["fqname"] for d in _json(out)["definitions"]] == [
            "server.router.api.v1.APIV1Service.CreateMemo"
        ]


def test_go_nested_module_prefix_maps_to_module_directory(tmp_path: Path, capsys) -> None:
    """PR-W2-5: a nested go.mod module path maps to its directory, not to the repo root.

    Oracle: per the Go module spec, ``example.com/svc/internal/x`` inside a module rooted at
    ``backend/`` is directory ``backend/internal/x``, stored as ``backend.internal.x``. A
    same-named ``internal.x.Svc.Foo`` at the repo root must not be returned.
    """
    repo = tmp_path / "mono"
    (repo / "backend").mkdir(parents=True)
    (repo / "backend" / "go.mod").write_text("module example.com/svc\n", encoding="utf-8")
    cache = tmp_path / "cache"
    _seed_go_index(
        repo,
        cache,
        ["go:backend", "go:root"],
        [
            ("backend.internal.x.Svc.Foo", "backend/internal/x/y.go"),
            ("internal.x.Svc.Foo", "internal/x/y.go"),
        ],
    )

    code, out, _ = _query(
        capsys,
        str(repo),
        "def",
        "example.com/svc/internal/x.Svc.Foo",
        "--json",
        "--cache-dir",
        str(cache),
    )
    assert code == EXIT_OK
    assert [d["fqname"] for d in _json(out)["definitions"]] == ["backend.internal.x.Svc.Foo"]


def test_go_module_root_package_symbol_maps_to_module_directory(tmp_path: Path, capsys) -> None:
    """PR-W2-5: ``<module>.Symbol`` names the package in the go.mod directory itself.

    Oracle: per the Go module spec the package at a module's root directory has import path
    equal to the module path, so ``example.com/svc.Svc.Bar`` with ``backend/go.mod`` is the
    symbol defined in ``backend/`` (stored ``backend.Svc.Bar``), not ``other.Svc.Bar``.
    """
    repo = tmp_path / "mono"
    (repo / "backend").mkdir(parents=True)
    (repo / "backend" / "go.mod").write_text("module example.com/svc\n", encoding="utf-8")
    cache = tmp_path / "cache"
    _seed_go_index(
        repo,
        cache,
        ["go:backend", "go:root"],
        [
            ("backend.Svc.Bar", "backend/svc.go"),
            ("other.Svc.Bar", "other/svc.go"),
        ],
    )

    code, out, _ = _query(
        capsys, str(repo), "def", "example.com/svc.Svc.Bar", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert [d["fqname"] for d in _json(out)["definitions"]] == ["backend.Svc.Bar"]


def test_bare_identifier_go_module_does_not_rewrite_python_names(tmp_path: Path, capsys) -> None:
    """A local ``module api`` go.mod must not hijack a non-Go dotted name ``api.routes.handler``.

    Oracle: Go import paths with module prefixes are slash-separated (Go module spec), so a
    dotted Python fqname is never a Go import path and must resolve exactly as stored.
    """
    repo = tmp_path / "poly"
    (repo / "services" / "api").mkdir(parents=True)
    (repo / "services" / "api" / "go.mod").write_text("module api\n", encoding="utf-8")
    cache = tmp_path / "cache"
    _seed_go_index(
        repo,
        cache,
        ["go:services/api"],
        [
            ("api.routes.handler", "api/routes.py"),
            ("services.api.routes.handler", "services/api/routes.go"),
        ],
    )

    code, out, _ = _query(
        capsys, str(repo), "def", "api.routes.handler", "--json", "--cache-dir", str(cache)
    )
    assert code == EXIT_OK
    assert [d["fqname"] for d in _json(out)["definitions"]] == ["api.routes.handler"]
