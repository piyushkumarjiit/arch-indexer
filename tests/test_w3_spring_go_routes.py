"""Tests for W3-6: Java Spring mapping/context-path routes and Go net/http verb patterns."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.config import RepoCachePaths
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.go_plugin import GoPlugin
from arch_indexer.plugins.java_plugin import JavaPlugin
from arch_indexer.store import IndexStore


def _index_java(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    paths: list[Path] = []
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        paths.append(path)
    unit = IndexUnit(
        unit_id="java:root",
        name="root",
        language="java",
        root_dir=tmp_path,
        files=paths,
    )
    return [e for e in JavaPlugin().index_unit_tier2(unit).entrypoints if e["kind"] == "http"]


def _index_go(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    paths: list[Path] = []
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        paths.append(path)
    unit = IndexUnit(
        unit_id="go:root",
        name="root",
        language="go",
        root_dir=tmp_path,
        files=paths,
    )
    return [e for e in GoPlugin().index_unit_tier2(unit).entrypoints if e["kind"] == "http"]


def test_spring_class_prefix_without_leading_slash_and_method_mappings(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/OwnerController.java": """
package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("api")
public class OwnerController {
    @GetMapping
    public void listRoot() {}

    @GetMapping("/owners")
    public void listOwners() {}

    @PostMapping("owners")
    public void createOwner() {}

    @PutMapping("/{id}")
    public void updateOwner() {}

    @DeleteMapping("/{id}")
    public void deleteOwner() {}

    @PatchMapping("/{id}")
    public void patchOwner() {}
}
""",
        },
    )
    got = {(e["method"], e["route_or_trigger"]) for e in eps}
    assert got == {
        ("GET", "/api"),
        ("GET", "/api/owners"),
        ("POST", "/api/owners"),
        ("PUT", "/api/{id}"),
        ("DELETE", "/api/{id}"),
        ("PATCH", "/api/{id}"),
    }


def test_spring_openapi_with_context_path(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src/main/resources").mkdir(parents=True)
    (repo / "src/main/java/com/example").mkdir(parents=True)
    (repo / "src/main/resources/application.properties").write_text(
        "server.servlet.context-path=/petclinic/\n",
        encoding="utf-8",
    )
    (repo / "src/main/resources/openapi.yml").write_text(
        """openapi: 3.0.1
info:
  title: Petclinic
  version: "1.0"
servers:
  - url: http://localhost:9966/petclinic/api
paths:
  /owners:
    get:
      operationId: listOwners
      responses:
        "200":
          description: ok
""",
        encoding="utf-8",
    )
    (repo / "src/main/java/com/example/OwnerController.java").write_text(
        """package com.example;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("api")
public class OwnerController implements OwnersApi {
    public void listOwners() {}
}
""",
        encoding="utf-8",
    )
    run_index(repo, offline=True, force_full=True, cache_dir=tmp_path / "cache")
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=tmp_path / "cache")
    store = IndexStore(paths.index_db)
    try:
        http_eps = [e for e in store.get_entrypoint_records() if e["kind"] == "http"]
    finally:
        store.close()
    assert any(
        e["method"] == "GET" and e["route_or_trigger"] == "/petclinic/api/owners" for e in http_eps
    )


def test_go_net_http_sprintf_and_method_constants(tmp_path: Path) -> None:
    eps = _index_go(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
    "fmt"
    "net/http"
)

var staticHash = "abc123"

func setupRoutes() {
    mux := http.NewServeMux()
    mux.Handle(fmt.Sprintf("GET /static/%s/{path...}", staticHash), http.NotFoundHandler())
    mux.HandleFunc(fmt.Sprintf("GET /static/%s/css/bundle.css", staticHash), handleCSS)
    mux.HandleFunc(http.MethodPost+" /items", handleCreate)
    mux.HandleFunc("CONNECT /tunnel", handleTunnel)
    mux.HandleFunc("TRACE /debug", handleTrace)
}

func handleCSS(w http.ResponseWriter, r *http.Request) {}
func handleCreate(w http.ResponseWriter, r *http.Request) {}
func handleTunnel(w http.ResponseWriter, r *http.Request) {}
func handleTrace(w http.ResponseWriter, r *http.Request) {}
""",
        },
    )
    got = {(e["method"], e["route_or_trigger"]) for e in eps}
    assert ("GET", "/static/{staticHash}/{path...}") in got
    assert ("GET", "/static/{staticHash}/css/bundle.css") in got
    assert ("POST", "/items") in got
    assert ("CONNECT", "/tunnel") in got
    assert ("TRACE", "/debug") in got


def test_go_wrapped_nested_indexed_handler_in_strip_prefix(tmp_path: Path) -> None:
    eps = _index_go(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import (
    "embed"
    "net/http"
)

var staticFS embed.FS

func fileServerWithCache(fs http.FileSystem) http.Handler {
    return http.FileServer(fs)
}

func setupServer() {
    mux := http.NewServeMux()
    mux.Handle(
        "/assets/{path...}",
        http.StripPrefix("/assets/", fileServerWithCache(http.FS(staticFS))),
    )
    mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
}
""",
        },
    )
    by_route = {e["route_or_trigger"]: e["symbol_fqname"] for e in eps}
    assert by_route["/assets/{path...}"] == "main.fileServerWithCache"
    assert by_route["/static/"] == "main.setupServer"


def test_spring_openapi_root_spec_with_subdir_context_path(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "backend/src/main/resources").mkdir(parents=True)
    (repo / "backend/src/main/java/com/example").mkdir(parents=True)
    (repo / "backend/src/main/resources/application.properties").write_text(
        "server.servlet.context-path=/petclinic/\n",
        encoding="utf-8",
    )
    (repo / "openapi.yml").write_text(
        """openapi: 3.0.1
info:
  title: Petclinic
  version: "1.0"
paths:
  /owners:
    get:
      operationId: listOwners
      responses:
        "200":
          description: ok
""",
        encoding="utf-8",
    )
    (repo / "backend/src/main/java/com/example/OwnerController.java").write_text(
        """package com.example;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("api")
public class OwnerController implements OwnersApi {
    public void listOwners() {}
}
""",
        encoding="utf-8",
    )
    run_index(repo, offline=True, force_full=True, cache_dir=tmp_path / "cache")
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=tmp_path / "cache")
    store = IndexStore(paths.index_db)
    try:
        http_eps = [e for e in store.get_entrypoint_records() if e["kind"] == "http"]
    finally:
        store.close()
    assert any(
        e["method"] == "GET" and e["route_or_trigger"] == "/petclinic/api/owners" for e in http_eps
    )


def test_go_wrapped_handler_precedence_over_nested_helper_calls(tmp_path: Path) -> None:
    eps = _index_go(
        tmp_path,
        {
            "go.mod": "module example.com/app\n\ngo 1.22\n",
            "main.go": """package main

import "net/http"

func newStore(name string) string { return name }
func prefixPath() string { return "/assets/" }
func getConfig() string { return "cfg" }

func handlePlaylist(store string) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {}
}

func handleAssets(w http.ResponseWriter, r *http.Request) {}
func handleSong(w http.ResponseWriter, r *http.Request) {}

func wrap(cfg string, next http.HandlerFunc) http.Handler {
    return next
}

func setupRoutes() {
    mux := http.NewServeMux()
    mux.HandleFunc("/playlists", handlePlaylist(newStore("db")))
    mux.Handle("/assets/", http.StripPrefix(prefixPath(), http.HandlerFunc(handleAssets)))
    mux.Handle("/songs", wrap(getConfig(), handleSong))
}
""",
        },
    )
    by_route = {e["route_or_trigger"]: e["symbol_fqname"] for e in eps}
    assert by_route["/playlists"] == "main.handlePlaylist"
    assert by_route["/assets/"] == "main.handleAssets"
    assert by_route["/songs"] == "main.handleSong"
