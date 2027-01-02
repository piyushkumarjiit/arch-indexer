# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for the Go language plugin (Tier 1 scip-go, Tier 2 tree-sitter-go, routers)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from arch_indexer import scip_pb2
from arch_indexer.cli import EXIT_DELTA_DETECTED, EXIT_OK, main
from arch_indexer.graph import load_graph
from arch_indexer.plugins.base import FallbackSignal, IndexingTier
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.toolchain import (
    RuntimeStatus,
    check_tool_status,
    detect_languages,
    detect_repo_files,
    ensure_toolchain,
    format_status_report,
    get_toolchain_status,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _deterministic_scip_go_tar(script_bytes: bytes = b"#!/bin/sh\necho 0.2.10\n") -> bytes:
    buf = io.BytesIO()
    with (
        gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w") as tar,
    ):
        info = tarfile.TarInfo("scip-go")
        info.size = len(script_bytes)
        info.mode = 0o755
        info.mtime = 0
        tar.addfile(info, io.BytesIO(script_bytes))
    return buf.getvalue()


def test_go_language_detection_and_vendor_exclusion(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "go_service", repo)
    vendor_file = repo / "vendor" / "github.com" / "pkg" / "errors.go"
    vendor_file.parent.mkdir(parents=True)
    vendor_file.write_text("package pkg\nfunc Wrap() {}\n", encoding="utf-8")

    matched = detect_repo_files(repo)
    assert "go.mod" in matched["go"]
    assert "cmd/api/main.go" in matched["go"]
    assert not any("vendor/" in p for p in matched["go"])

    langs = detect_languages(repo)
    assert "go" in langs
    assert "infra" in langs

    plugin = GoPlugin()
    units = plugin.detect(repo)
    assert len(units) == 1
    unit = units[0]
    assert unit.unit_id == "go:root"
    assert unit.language == "go"
    assert unit.name == "example.com/ordersvc"
    assert unit.metadata["go_mod"] == "go.mod"
    assert unit.metadata["module_path"] == "example.com/ordersvc"
    assert all("vendor" not in f.parts for f in unit.files)


def test_go_multi_gomod_and_standalone_detection(tmp_path: Path) -> None:
    repo = tmp_path / "mono"
    (repo / "services" / "billing").mkdir(parents=True)
    (repo / "services" / "billing" / "go.mod").write_text(
        "module example.com/billing\n", encoding="utf-8"
    )
    (repo / "services" / "billing" / "main.go").write_text(
        "package main\nfunc main() {}\n", encoding="utf-8"
    )
    (repo / "tools").mkdir()
    (repo / "tools" / "gen.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")

    units = GoPlugin().detect(repo)
    by_id = {u.unit_id: u for u in units}
    assert set(by_id) == {"go:services/billing", "go:root"}
    assert by_id["go:services/billing"].name == "example.com/billing"
    assert [p.name for p in by_id["go:root"].files] == ["gen.go"]


def test_go_nested_module_dirs_resolve_only_through_their_own_module(tmp_path: Path) -> None:
    repo = tmp_path / "mono"
    (repo / "cmd" / "api").mkdir(parents=True)
    (repo / "services" / "billing" / "internal").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/root\n\ngo 1.22\n", encoding="utf-8")
    (repo / "services" / "billing" / "go.mod").write_text(
        "module example.com/billing\n\ngo 1.22\n", encoding="utf-8"
    )
    (repo / "services" / "billing" / "internal" / "store.go").write_text(
        "package internal\n\nfunc Open() {}\n", encoding="utf-8"
    )
    (repo / "cmd" / "api" / "main.go").write_text(
        "package main\n"
        "\n"
        "import (\n"
        '\t"example.com/billing/internal"\n'
        '\t"example.com/root/services/billing/internal"\n'
        ")\n"
        "\n"
        "func main() {\n"
        "\tinternal.Open()\n"
        "}\n",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    units = {u.unit_id: u for u in plugin.detect(repo)}
    nested_records, _ = plugin.extract_definitions(units["go:services/billing"])
    res = plugin.index_unit_tier2(
        units["go:root"], symbol_context={"file_records": {"go": nested_records}}
    )

    import_refs = {
        (r["symbol_fqname"], r["line"]) for r in res.references if r["ref_kind"] == "import"
    }
    unresolved = {r["raw_symbol"] for r in res.unresolved_refs}
    assert ("services.billing.internal", 4) in import_refs
    assert "example.com/billing/internal" not in unresolved
    assert ("services.billing.internal", 5) not in import_refs
    assert "example.com/root/services/billing/internal" in unresolved


def test_go_tier2_symbols_docstrings_and_visibility(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "go_service", repo)
    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)

    assert res.success is True
    assert res.tier == IndexingTier.TIER2
    assert res.fallback_reason == "tool_unavailable"

    syms = {s["fqname"]: s for s in res.symbols}
    assert "internal.orders.OrderRepository" in syms
    assert syms["internal.orders.OrderRepository"]["kind"] == "interface"
    assert syms["internal.orders.OrderRepository"]["visibility"] == "public"
    assert "persists order records" in (syms["internal.orders.OrderRepository"]["docstring"] or "")

    assert "internal.orders.OrderRepository.Save" in syms
    assert syms["internal.orders.OrderRepository.Save"]["kind"] == "method"

    assert "internal.orders.Service" in syms
    assert syms["internal.orders.Service"]["kind"] == "class"

    assert "internal.orders.Service.CreateOrder" in syms
    assert syms["internal.orders.Service.CreateOrder"]["kind"] == "method"
    assert syms["internal.orders.Service.CreateOrder"]["visibility"] == "public"

    assert "cmd.api.healthHandler" in syms
    assert syms["cmd.api.healthHandler"]["kind"] == "function"
    assert syms["cmd.api.healthHandler"]["visibility"] == "package"


def test_go_routers_main_and_cobra_entrypoints(tmp_path: Path) -> None:
    repo = tmp_path / "routers"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/routers\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/labstack/echo/v4"
	"github.com/spf13/cobra"
)

func authGuard() {}
func createItem() {}
func listItems() {}
func updateItem() {}
func deleteUser() {}
func runServe(cmd *cobra.Command, args []string) {}

func registerGin(r *gin.Engine) {
	v1 := r.Group("/v1")
	v1.Use(authGuard)
	v1.POST("/items", createItem)
}

func registerEcho() {
	e := echo.New()
	api := e.Group("/api")
	api.GET("/items/:id", listItems)
	e.Add("PATCH", "/items/:id", updateItem)
}

func registerChi() {
	r := chi.NewRouter()
	r.Route("/admin", func(sub chi.Router) {
		sub.Delete("/users/{id}", deleteUser)
	})
}

func main() {
	_ = &cobra.Command{Use: "serve", Run: runServe}
	http.HandleFunc("GET /ping", listItems)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)

    by_route = {(e["kind"], e.get("method"), e["route_or_trigger"]): e for e in res.entrypoints}
    assert ("main", None, "package main") in by_route
    assert ("cli", None, "serve") in by_route
    assert by_route[("cli", None, "serve")]["symbol_fqname"] == "main.runServe"

    assert ("http", "GET", "/ping") in by_route
    assert by_route[("http", "GET", "/ping")]["symbol_fqname"] == "main.listItems"

    gin_ep = by_route[("http", "POST", "/v1/items")]
    assert gin_ep["symbol_fqname"] == "main.createItem"
    assert json.loads(gin_ep["auth_symbols_json"]) == ["authGuard"]

    assert ("http", "GET", "/api/items/:id") in by_route
    assert by_route[("http", "GET", "/api/items/:id")]["symbol_fqname"] == "main.listItems"
    assert ("http", "PATCH", "/items/:id") in by_route
    assert by_route[("http", "PATCH", "/items/:id")]["symbol_fqname"] == "main.updateItem"

    assert ("http", "DELETE", "/admin/users/{id}") in by_route
    assert by_route[("http", "DELETE", "/admin/users/{id}")]["symbol_fqname"] == "main.deleteUser"


def test_go_net_http_server_is_not_classified_as_external_http_sink(tmp_path: Path) -> None:
    repo = tmp_path / "srv"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/srv\ngo 1.21\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import "net/http"

func hello(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func main() {
	http.HandleFunc("/hello", hello)
	_ = http.ListenAndServe(":8080", nil)
}
""",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )
    graph = load_graph(repo / "docs" / "graph.json")
    assert graph["external_sinks"] == []
    assert any(n["id"] == "ep:ANY:/hello" for n in graph["nodes"])


def test_go_tier1_unavailable_and_synthetic_scip_ingest(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "go_service", repo)
    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]

    # Missing scip-go returns tool_unavailable FallbackSignal
    sig = plugin.index_unit_tier1(unit, {"cache_dir": tmp_path / "empty_cache"})
    assert isinstance(sig, FallbackSignal)
    assert sig.reason == "tool_unavailable"

    # Mock installed scip-go writing a valid SCIP index with implements/overrides relationships
    cache_dir = tmp_path / "cache"
    bin_path = cache_dir / "tools" / "go" / "scip-go-0.2.10" / "scip-go"
    bin_path.parent.mkdir(parents=True)
    bin_path.write_text("#!/bin/sh\necho 0.2.10\n", encoding="utf-8")
    bin_path.chmod(0o755)
    (bin_path.parent / ".arch-indexer-tool.json").write_text(
        json.dumps({"tool": "scip-go", "version": "0.2.10"}), encoding="utf-8"
    )

    mod = "scip-go gomod example.com/ordersvc 1 `example.com/ordersvc/internal/orders`"
    pkg_sym = f"{mod}/"
    iface_sym = f"{mod}/OrderRepository#"
    iface_m = f"{mod}/OrderRepository#Save."
    svc_sym = f"{mod}/Service#"
    svc_save = f"{mod}/Service#Save()."
    svc_create = f"{mod}/Service#CreateOrder()."
    sql_exec = "scip-go gomod github.com/golang/go/src go1.21 `database/sql`/DB#Exec()."

    def slr(line: int, start: int, end: int) -> scip_pb2.SingleLineRange:
        return scip_pb2.SingleLineRange(line=line, start_character=start, end_character=end)

    scip_index = scip_pb2.Index(
        metadata=scip_pb2.Metadata(text_document_encoding=scip_pb2.UTF8),
        documents=[
            scip_pb2.Document(
                relative_path="internal/orders/service.go",
                language="Go",
                occurrences=[
                    scip_pb2.Occurrence(
                        symbol=pkg_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        single_line_range=slr(0, 8, 14),
                    ),
                    scip_pb2.Occurrence(
                        symbol=iface_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        single_line_range=slr(9, 5, 20),
                    ),
                    scip_pb2.Occurrence(
                        symbol=iface_m,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        single_line_range=slr(10, 1, 5),
                    ),
                    scip_pb2.Occurrence(
                        symbol=svc_sym,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        single_line_range=slr(14, 5, 12),
                    ),
                    scip_pb2.Occurrence(
                        symbol=svc_save,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        single_line_range=slr(26, 18, 22),
                    ),
                    scip_pb2.Occurrence(
                        symbol=svc_create,
                        symbol_roles=scip_pb2.SymbolRole.Definition,
                        single_line_range=slr(32, 18, 29),
                    ),
                    scip_pb2.Occurrence(
                        symbol=sql_exec,
                        symbol_roles=scip_pb2.SymbolRole.ReadAccess,
                        single_line_range=slr(27, 13, 17),
                    ),
                ],
                symbols=[
                    scip_pb2.SymbolInformation(
                        symbol=pkg_sym,
                        display_name="orders",
                        kind=scip_pb2.SymbolInformation.Package,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=iface_sym,
                        display_name="OrderRepository",
                        kind=scip_pb2.SymbolInformation.Interface,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=iface_m,
                        display_name="Save",
                        kind=scip_pb2.SymbolInformation.MethodSpecification,
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=svc_sym,
                        display_name="Service",
                        kind=scip_pb2.SymbolInformation.Struct,
                        relationships=[
                            scip_pb2.Relationship(symbol=iface_sym, is_implementation=True),
                        ],
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=svc_save,
                        display_name="Save",
                        kind=scip_pb2.SymbolInformation.Method,
                        relationships=[
                            scip_pb2.Relationship(symbol=iface_m, is_implementation=True),
                        ],
                    ),
                    scip_pb2.SymbolInformation(
                        symbol=svc_create,
                        display_name="CreateOrder",
                        kind=scip_pb2.SymbolInformation.Method,
                    ),
                ],
            )
        ],
    )

    def fake_run(cmd, *args, **kwargs):
        out_idx = cmd.index("--output") + 1
        Path(cmd[out_idx]).write_bytes(scip_index.SerializeToString())
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        patch(
            "arch_indexer.plugins.go_plugin.check_host_runtimes",
            return_value={"go": RuntimeStatus("go", True, "1.24.0", "1.21", "OK")},
        ),
        patch("arch_indexer.plugins.go_plugin.subprocess.run", side_effect=fake_run),
    ):
        result = plugin.index_unit_tier1(unit, {"cache_dir": cache_dir})

    assert not isinstance(result, FallbackSignal)
    assert result.tier == IndexingTier.TIER1
    files_by_path = {f["path"]: f for f in result.files}
    assert files_by_path["internal/orders/service.go"]["tier"] == "scip"
    assert files_by_path["cmd/api/main.go"]["tier"] == "tree-sitter"
    assert files_by_path["cmd/api/main.go"]["fallback_reason"] == "partial_scip_coverage"

    rels = {(r["source_fqname"], r["kind"], r["target_fqname"]) for r in result.symbol_relations}
    assert (
        "internal.orders.Service",
        "implements",
        "internal.orders.OrderRepository",
    ) in rels
    assert (
        "internal.orders.Service.Save",
        "overrides",
        "internal.orders.OrderRepository.Save",
    ) in rels


def test_go_toolchain_ensure_and_status(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "go_service", repo)
    cache = tmp_path / "cache"

    tar_data = _deterministic_scip_go_tar()
    tar_sha = hashlib.sha256(tar_data).hexdigest()

    manifest = {
        "tools": {
            "scip-go": {
                "version": "0.2.10",
                "tag": "v0.2.10",
                "install_type": "tar-download",
                "install_dir": "go",
                "filename": "scip-go",
                "archives": {
                    k: {
                        "filename": "scip-go.tar.gz",
                        "url": "https://example.com/scip-go.tar.gz",
                        "sha256": tar_sha,
                    }
                    for k in ("linux_x64", "linux_aarch64", "darwin_arm64")
                },
            }
        },
        "runtimes": {
            "node_min_version": "18.0.0",
            "java_min_version": "17",
            "go_min_version": "1.21",
        },
    }

    def fake_download(url: str, expected_sha: str, dest: Path) -> None:
        assert expected_sha == tar_sha
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(tar_data)

    mocked_rt = {
        "python": RuntimeStatus("python", True, "3.12.0"),
        "node": RuntimeStatus("node", True, "v20.0.0"),
        "java": RuntimeStatus("java", True, "21"),
        "mvn": RuntimeStatus("mvn", True, "3.9.9"),
        "go": RuntimeStatus("go", True, "1.24.0", "1.21", "OK"),
    }

    with (
        patch("arch_indexer.toolchain.load_toolchain_manifest", return_value=manifest),
        patch("arch_indexer.toolchain.check_host_runtimes", return_value=mocked_rt),
        patch("arch_indexer.toolchain._download_verified", side_effect=fake_download),
    ):
        res = ensure_toolchain(repo, cache_dir=cache)
        assert "go" in res["active_languages"]
        assert "scip-go" in res["installed"]
        status = check_tool_status("scip-go", cache_dir=cache)
        assert status.installed is True

        report = get_toolchain_status(repo, cache_dir=cache)
        text = format_status_report(report)
        assert "go" in text
        assert "scip-go" in text

        res2 = ensure_toolchain(repo, cache_dir=cache)
        assert "scip-go" in res2["skipped"]


def test_go_end_to_end_index_graph_dependencies_queries_and_relocation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES_DIR / "go_service", repo)
    cache = tmp_path / "cache"

    assert (
        main(["index", str(repo), "--offline", "--force-full", "--cache-dir", str(cache)])
        == EXIT_DELTA_DETECTED
    )

    graph = load_graph(repo / "docs" / "graph.json")
    assert graph["tier_summary"]["excluded_test_files"] == 1
    assert not any(f["path"].endswith("_test.go") for f in graph["files"])

    ds_ids = {d["id"] for d in graph["data_stores"]}
    ext_ids = {e["id"] for e in graph["external_sinks"]}
    assert {"ds:sql", "ds:redis"} <= ds_ids
    assert "ext:host:payments.example.com" in ext_ids

    node_ids = {n["id"] for n in graph["nodes"]}
    assert "ep:main:main" in node_ids
    assert "ep:GET:/health" in node_ids
    assert "ep:POST:/orders" in node_ids
    assert "ep:GET:/orders/{id}" in node_ids

    # Dependencies catalog includes go.mod & Go imports
    deps = json.loads((repo / "docs" / "arch" / "dependencies.json").read_text(encoding="utf-8"))
    by_pkg = {(p["ecosystem"], p["package"]): p for p in deps["packages"]}
    assert ("go", "github.com/gin-gonic/gin") in by_pkg
    assert ("go", "github.com/redis/go-redis") in by_pkg
    assert by_pkg[("go", "github.com/redis/go-redis")]["classification"]["boundary"] == "datastore"
    assert ("go", "database/sql") in by_pkg
    assert by_pkg[("go", "database/sql")]["classification"]["rule_id"] == "builtin:go.database.sql"
    assert by_pkg[("go", "database/sql")]["classification"]["kind"] == "sql"
    # Internal packages must not appear as external dependencies
    assert not any(pkg.startswith("example.com/ordersvc") for _, pkg in by_pkg)

    # Evidence invariant across overview + chunks
    overview = json.loads((repo / "docs" / "arch" / "overview.json").read_text(encoding="utf-8"))
    assert any(p["id"] == "part:api" for p in overview["parts"])
    for part in overview["parts"]:
        assert part["evidence"]
    for part_id, meta in overview["chunks"].items():
        raw = (repo / "docs" / "arch" / "chunks" / meta["file"]).read_text(encoding="utf-8")
        payload = json.loads(raw.split(", ", 1)[1].removesuffix(");\n"))
        for node in payload["nodes"]:
            assert node["evidence"], f"{part_id} {node['id']} missing evidence"
        for edge in payload["edges"]:
            assert edge["evidence"], f"{part_id} {edge} missing evidence"

    # CLI query surface
    assert main(["query", str(repo), "def", "CreateOrder", "--cache-dir", str(cache)]) == EXIT_OK
    assert main(["query", str(repo), "entrypoints", "--cache-dir", str(cache)]) == EXIT_OK
    assert main(["query", str(repo), "units", "--cache-dir", str(cache)]) == EXIT_OK

    ep_buf = io.StringIO()
    with patch("sys.stdout", ep_buf):
        assert (
            main(["query", str(repo), "entrypoints", "--json", "--cache-dir", str(cache)])
            == EXIT_OK
        )
    eps = json.loads(ep_buf.getvalue())["entrypoints"]
    post_ep = next(ep for ep in eps if ep["route_or_trigger"] == "/orders")
    buf = io.StringIO()
    with patch("sys.stdout", buf):
        assert (
            main(["query", str(repo), "flow-trace", str(post_ep["id"]), "--cache-dir", str(cache)])
            == EXIT_OK
        )
    trace_out = buf.getvalue()
    assert "[datastore]" in trace_out
    assert "[external-sink]" in trace_out

    # Pure comment/line-shift edit on Go file triggers zero-token citation relocation
    (repo / "docs" / "DESIGN.md").write_text(
        """<!-- SECTION:design-sec1:START -->
## 1. Architecture Overview

Order creation runs in `CreateOrder`[^1].
<!-- SECTION:design-sec1:END -->

<!-- SECTION:design-sec2:START -->
## 2. Components & Modules

See `CreateOrder`[^1].
<!-- SECTION:design-sec2:END -->

<!-- SECTION:design-sec3:START -->
## 3. Control & Data Flows

See `CreateOrder`[^1].
<!-- SECTION:design-sec3:END -->

<!-- SECTION:design-sec4:START -->
## 4. Data Model

See `CreateOrder`[^1].
<!-- SECTION:design-sec4:END -->

<!-- SECTION:design-sec5:START -->
## 5. Interfaces & Entry Points

See `CreateOrder`[^1].
<!-- SECTION:design-sec5:END -->

<!-- SECTION:design-sec6:START -->
## 6. Security

See `CreateOrder`[^1].
<!-- SECTION:design-sec6:END -->

<!-- SECTION:design-sec7:START -->
## 7. Deployment & Infrastructure

See `CreateOrder`[^1].
<!-- SECTION:design-sec7:END -->

<!-- SECTION:design-sec8:START -->
## 8. Known Gaps & Limitations

See `CreateOrder`[^1].
<!-- SECTION:design-sec8:END -->

## References
[^1]: `internal/orders/service.go:33` — `CreateOrder`
""",
        encoding="utf-8",
    )
    (repo / "docs" / "USER_GUIDE.md").write_text(
        """<!-- SECTION:guide-sec1:START -->
## 1. System Overview

Creates orders[^1].
<!-- SECTION:guide-sec1:END -->

<!-- SECTION:guide-sec2:START -->
## 2. User Roles & Permissions

API callers[^1].
<!-- SECTION:guide-sec2:END -->

<!-- SECTION:guide-sec3:START -->
## 3. Role Workflows

POST /orders[^1].
<!-- SECTION:guide-sec3:END -->

## References
[^1]: `internal/orders/service.go:33` — `CreateOrder`
""",
        encoding="utf-8",
    )
    # Initial index after writing docs records doc state
    assert (
        main(
            [
                "index",
                str(repo),
                "--offline",
                "--auto-relocate-citations",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )

    svc_path = repo / "internal" / "orders" / "service.go"
    svc_text = svc_path.read_text(encoding="utf-8")
    svc_path.write_text("// header comment\n\n" + svc_text, encoding="utf-8")

    assert (
        main(
            [
                "index",
                str(repo),
                "--offline",
                "--auto-relocate-citations",
                "--cache-dir",
                str(cache),
            ]
        )
        == EXIT_OK
    )
    assert "`internal/orders/service.go:35` — `CreateOrder`" in (
        repo / "docs" / "DESIGN.md"
    ).read_text(encoding="utf-8")


def test_go_net_http_3arg_handle_with_http_method_is_not_route(tmp_path: Path) -> None:
    repo = tmp_path / "gw_handle"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/gw\n\ngo 1.22\n", encoding="utf-8")
    (repo / "main.go").write_text(
        """package main

import "net/http"

type ServeMux struct{}

func (m *ServeMux) Handle(meth, pattern string, h http.Handler) {}

func health(w http.ResponseWriter, r *http.Request) {}

func register(mux *ServeMux, stdMux *http.ServeMux, h http.Handler) {
	mux.Handle(http.MethodPost, "/api/v1/memos", h)
	mux.Handle("GET", "/api/v1/items", h)
	stdMux.Handle("/health", http.HandlerFunc(health))
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)

    http_eps = [e for e in res.entrypoints if e["kind"] == "http"]
    routes = {(e["method"], e["route_or_trigger"]) for e in http_eps}
    assert ("ANY", "/POST") not in routes
    assert ("ANY", "/GET") not in routes
    assert ("ANY", "/health") in routes


def test_go_generated_pb_gw_files_skip_http_routes_but_keep_symbols(tmp_path: Path) -> None:
    repo = tmp_path / "pb_gw"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/pbgw\n\ngo 1.22\n", encoding="utf-8")
    gen_dir = repo / "proto" / "gen" / "api"
    gen_dir.mkdir(parents=True)
    (gen_dir / "memo_service.pb.gw.go").write_text(
        """// Code generated by protoc-gen-grpc-gateway. DO NOT EDIT.
package api

import "net/http"

func RegisterMemoServiceHandlerServer(mux *http.ServeMux) {
	mux.HandleFunc("/gen/memos", func(w http.ResponseWriter, r *http.Request) {})
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import "net/http"

func live(w http.ResponseWriter, r *http.Request) {}

func main() {
	http.HandleFunc("/live", live)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)

    http_routes = {
        (e["method"], e["route_or_trigger"]) for e in res.entrypoints if e["kind"] == "http"
    }
    assert ("ANY", "/live") in http_routes
    assert ("ANY", "/gen/memos") not in http_routes
    sym_fqnames = {s["fqname"] for s in res.symbols}
    assert "proto.gen.api.RegisterMemoServiceHandlerServer" in sym_fqnames


def test_go_generated_interface_implements_relation_preserved(tmp_path: Path) -> None:
    repo = tmp_path / "pb_impl"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/pbimpl\n\ngo 1.22\n", encoding="utf-8")
    gen_dir = repo / "proto" / "gen" / "api"
    gen_dir.mkdir(parents=True)
    (gen_dir / "memo_service_grpc.pb.go").write_text(
        """// Code generated by protoc-gen-go-grpc. DO NOT EDIT.
package api

type MemoServiceServer interface {
	GetMemo()
	ListMemos()
}
""",
        encoding="utf-8",
    )
    svc_dir = repo / "server"
    svc_dir.mkdir()
    (svc_dir / "service.go").write_text(
        """package server

type APIService struct{}

func (s *APIService) GetMemo() {}
func (s *APIService) ListMemos() {}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)

    impls = {
        (r["source_fqname"], r["target_fqname"], r["kind"])
        for r in res.symbol_relations
        if r["kind"] == "implements"
    }
    assert (
        "server.APIService",
        "proto.gen.api.MemoServiceServer",
        "implements",
    ) in impls


@pytest.mark.parametrize(
    ("public_bypass", "expected_status"),
    [
        (False, "protected"),
        (True, "not_determined"),
    ],
)
def test_go_dispatch_table_routes_and_conditional_negative_case(
    tmp_path: Path, public_bypass: bool, expected_status: str
) -> None:
    repo = tmp_path / f"disp_{public_bypass}"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/disp\n\ngo 1.22\n", encoding="utf-8")
    api_dir = repo / "internal" / "api"
    api_dir.mkdir(parents=True)
    bypass_code = (
        "\tif routing.Public {\n\t\trouting.Continue(w, r)\n\t\treturn\n\t}\n"
        if public_bypass
        else ""
    )
    (api_dir / "routing.go").write_text(
        """package api

import "net/http"

type apiRoute struct {
	Url       string
	Public    bool
	execution func(w http.ResponseWriter, r *http.Request)
}

func (rt apiRoute) Continue(w http.ResponseWriter, r *http.Request) {
	rt.execution(w, r)
}

var routes = []apiRoute{
	{Url: "/info/version", execution: apiVersion},
	{Url: "/files/download/", execution: apiDownload},
	{Url: "/files/delete", execution: apiDelete},
}

func getRouting(url string) (apiRoute, bool) {
	for _, route := range routes {
		if route.Url == url {
			return route, true
		}
	}
	return apiRoute{}, false
}

func apiVersion(w http.ResponseWriter, r *http.Request) {}
func apiDownload(w http.ResponseWriter, r *http.Request) {}
func apiDelete(w http.ResponseWriter, r *http.Request) {}
""",
        encoding="utf-8",
    )
    (api_dir / "api.go").write_text(
        f"""package api

import (
	"net/http"
	"strings"
)

func sendError(w http.ResponseWriter, code int, msg string) {{
	w.WriteHeader(code)
	_, _ = w.Write([]byte(msg))
}}

func isAuthorised(r *http.Request) bool {{
	return r.Header.Get("apikey") != ""
}}

func Process(w http.ResponseWriter, r *http.Request) {{
	u := strings.Replace(r.URL.Path, "/api", "", 1)
	routing, ok := getRouting(u)
	if !ok {{
		sendError(w, http.StatusBadRequest, "bad")
		return
	}}
{bypass_code}\tif !isAuthorised(r) {{
		sendError(w, http.StatusUnauthorized, "unauthorized")
		return
	}}
	routing.Continue(w, r)
}}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/disp/internal/api"
)

func processApi(w http.ResponseWriter, r *http.Request) {
	api.Process(w, r)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", processApi)
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert "/api/info/version" in eps
    assert "/api/files/download/" in eps
    assert "/api/files/delete" in eps
    assert "/api/" not in eps
    assert eps["/api/info/version"]["symbol_fqname"] == "internal.api.apiVersion"
    assert eps["/api/info/version"]["auth_status"] == expected_status
    assert eps["/api/files/delete"]["auth_status"] == expected_status


def test_go_dispatch_table_resolves_imported_handler_fqname(tmp_path: Path) -> None:
    repo = tmp_path / "disp_imp"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/dispimp\n\ngo 1.22\n", encoding="utf-8")
    handlers_dir = repo / "internal" / "handlers"
    handlers_dir.mkdir(parents=True)
    (handlers_dir / "users.go").write_text(
        """package handlers

import "net/http"

func GetUser(w http.ResponseWriter, r *http.Request) {}
""",
        encoding="utf-8",
    )
    api_dir = repo / "internal" / "api"
    api_dir.mkdir(parents=True)
    (api_dir / "routing.go").write_text(
        """package api

import (
	"net/http"
	h "example.com/dispimp/internal/handlers"
)

type apiRoute struct {
	Url       string
	execution func(w http.ResponseWriter, r *http.Request)
}

var routes = []apiRoute{
	{Url: "/users/get", execution: h.GetUser},
}

func Process(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	for _, rt := range routes {
		if rt.Url == r.URL.Path {
			rt.execution(w, r)
			return
		}
	}
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/dispimp/internal/api"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", api.Process)
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert "/api/users/get" in eps
    assert eps["/api/users/get"]["symbol_fqname"] == "internal.handlers.GetUser"


def test_go_login_set_in_sibling_package_drops_guard_proof(tmp_path: Path) -> None:
    repo = tmp_path / "login_set_sibling"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/sib\n\ngo 1.22\n", encoding="utf-8")
    (repo / "dev").mkdir()
    (repo / "dev" / "dev.go").write_text(
        """package dev

import "net/http"

func Inject(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer dev")
		next.ServeHTTP(w, r)
	})
}
""",
        encoding="utf-8",
    )
    (repo / "auth").mkdir()
    (repo / "auth" / "auth.go").write_text(
        """package auth

import "net/http"

func Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/sib/auth"
	"example.com/sib/dev"
)

func secret(w http.ResponseWriter, r *http.Request) {}

func main() {
	mux := http.NewServeMux()
	mux.Handle("/secret", dev.Inject(auth.Require(http.HandlerFunc(secret))))
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert eps["/secret"]["auth_status"] == "not_determined"


def test_go_dispatch_guard_drops_proof_when_sibling_sets_login_header(tmp_path: Path) -> None:
    repo = tmp_path / "disp_login_set"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/dispset\n\ngo 1.22\n", encoding="utf-8")
    (repo / "dev").mkdir()
    (repo / "dev" / "dev.go").write_text(
        """package dev

import "net/http"

func Inject(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer dev")
		next.ServeHTTP(w, r)
	})
}
""",
        encoding="utf-8",
    )
    (repo / "api").mkdir()
    (repo / "api" / "dispatch.go").write_text(
        """package api

import "net/http"

type routeEntry struct {
	Url       string
	execution func(w http.ResponseWriter, r *http.Request)
}

var routes = []routeEntry{
	{Url: "/users/get", execution: getUser},
}

func getUser(w http.ResponseWriter, r *http.Request) {}

func Dispatch(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	for _, rt := range routes {
		if rt.Url == r.URL.Path {
			rt.execution(w, r)
			return
		}
	}
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/dispset/api"
	"example.com/dispset/dev"
)

func main() {
	mux := http.NewServeMux()
	mux.Handle("/api/", dev.Inject(http.HandlerFunc(api.Dispatch)))
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert "/api/users/get" in eps
    assert eps["/api/users/get"]["auth_status"] == "not_determined"


def test_go_dispatch_guard_range_before_refusal_not_determined(tmp_path: Path) -> None:
    repo = tmp_path / "disp_range_before_refusal"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/disprange\n\ngo 1.22\n", encoding="utf-8")
    (repo / "api").mkdir()
    (repo / "api" / "dispatch.go").write_text(
        """package api

import "net/http"

type routeEntry struct {
	Url       string
	execution func(w http.ResponseWriter, r *http.Request)
}

var routes = []routeEntry{
	{Url: "/users/get", execution: getUser},
}

func getUser(w http.ResponseWriter, r *http.Request) {}

func Dispatch(w http.ResponseWriter, r *http.Request) {
	for _, rt := range routes {
		if rt.Url == r.URL.Path {
			rt.execution(w, r)
			return
		}
	}
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	http.NotFound(w, r)
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/disprange/api"
)

func main() {
	mux := http.NewServeMux()
	mux.Handle("/api/", http.HandlerFunc(api.Dispatch))
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert "/api/users/get" in eps
    assert eps["/api/users/get"]["auth_status"] == "not_determined"


@pytest.mark.parametrize("loop_before_refusal", [True, False])
def test_go_dispatch_guard_index_only_range_not_determined(
    tmp_path: Path, loop_before_refusal: bool
) -> None:
    repo = tmp_path / f"disp_index_range_{loop_before_refusal}"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/dispidx\n\ngo 1.22\n", encoding="utf-8")
    (repo / "api").mkdir()
    loop_code = (
        "\tfor i := range routes {\n"
        "\t\tif routes[i].Url == r.URL.Path {\n"
        "\t\t\troutes[i].execution(w, r)\n"
        "\t\t\treturn\n"
        "\t\t}\n"
        "\t}\n"
    )
    auth_code = (
        '\tif r.Header.Get("Authorization") == "" {\n'
        '\t\thttp.Error(w, "no", http.StatusUnauthorized)\n'
        "\t\treturn\n"
        "\t}\n"
    )
    body_code = (loop_code + auth_code) if loop_before_refusal else (auth_code + loop_code)
    (repo / "api" / "dispatch.go").write_text(
        f"""package api

import "net/http"

type routeEntry struct {{
	Url       string
	execution func(w http.ResponseWriter, r *http.Request)
}}

var routes = []routeEntry{{
	{{Url: "/users/get", execution: getUser}},
}}

func getUser(w http.ResponseWriter, r *http.Request) {{}}

func Dispatch(w http.ResponseWriter, r *http.Request) {{
{body_code}	http.NotFound(w, r)
}}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/dispidx/api"
)

func main() {
	mux := http.NewServeMux()
	mux.Handle("/api/", http.HandlerFunc(api.Dispatch))
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert "/api/users/get" in eps
    assert eps["/api/users/get"]["auth_status"] == "not_determined"


@pytest.mark.parametrize("loop_before_refusal", [True, False])
def test_go_dispatch_guard_pointer_alias_range_not_determined(
    tmp_path: Path, loop_before_refusal: bool
) -> None:
    repo = tmp_path / f"disp_ptr_range_{loop_before_refusal}"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/dispptr\n\ngo 1.22\n", encoding="utf-8")
    (repo / "api").mkdir()
    loop_code = (
        "\tfor i := range routes {\n"
        "\t\trt := &routes[i]\n"
        "\t\tif rt.Url == r.URL.Path {\n"
        "\t\t\trt.execution(w, r)\n"
        "\t\t\treturn\n"
        "\t\t}\n"
        "\t}\n"
    )
    auth_code = (
        '\tif r.Header.Get("Authorization") == "" {\n'
        '\t\thttp.Error(w, "no", http.StatusUnauthorized)\n'
        "\t\treturn\n"
        "\t}\n"
    )
    body_code = (loop_code + auth_code) if loop_before_refusal else (auth_code + loop_code)
    (repo / "api" / "dispatch.go").write_text(
        f"""package api

import "net/http"

type routeEntry struct {{
	Url       string
	execution func(w http.ResponseWriter, r *http.Request)
}}

var routes = []routeEntry{{
	{{Url: "/users/get", execution: getUser}},
}}

func getUser(w http.ResponseWriter, r *http.Request) {{}}

func Dispatch(w http.ResponseWriter, r *http.Request) {{
{body_code}	http.NotFound(w, r)
}}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/dispptr/api"
)

func main() {
	mux := http.NewServeMux()
	mux.Handle("/api/", http.HandlerFunc(api.Dispatch))
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert "/api/users/get" in eps
    assert eps["/api/users/get"]["auth_status"] == "not_determined"


def test_go_dev_inject_with_struct_method_auth_require_not_determined(tmp_path: Path) -> None:
    repo = tmp_path / "dev_inject_struct_require"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/devreq\n\ngo 1.22\n", encoding="utf-8")
    (repo / "dev").mkdir()
    (repo / "dev" / "dev.go").write_text(
        """package dev

import "net/http"

func Inject(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer dev")
		next.ServeHTTP(w, r)
	})
}
""",
        encoding="utf-8",
    )
    (repo / "auth").mkdir()
    (repo / "auth" / "auth.go").write_text(
        """package auth

import "net/http"

type Middleware struct{}

func New() *Middleware { return &Middleware{} }

func (m *Middleware) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
""",
        encoding="utf-8",
    )
    (repo / "main.go").write_text(
        """package main

import (
	"net/http"
	"example.com/devreq/auth"
	"example.com/devreq/dev"
)

func secret(w http.ResponseWriter, r *http.Request) {}

func main() {
	mw := auth.New()
	mux := http.NewServeMux()
	mux.Handle("/secret", dev.Inject(mw.Require(http.HandlerFunc(secret))))
	http.ListenAndServe(":8080", mux)
}
""",
        encoding="utf-8",
    )

    plugin = GoPlugin()
    unit = plugin.detect(repo)[0]
    res = plugin.index_unit_tier2(unit)
    eps = {ep["route_or_trigger"]: ep for ep in res.entrypoints if ep["kind"] == "http"}
    assert eps["/secret"]["auth_status"] == "not_determined"
