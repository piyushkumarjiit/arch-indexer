# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for PR-11a: non-Python controller annotations/attributes and JVM/Rust/Go route packs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from arch_indexer.config import RepoCachePaths
from arch_indexer.core.framework_detect import detect_framework_coverage
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _index_entrypoints(repo: Path, cache_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    run_index(repo, offline=True, force_full=True, cache_dir=cache_dir)
    paths = RepoCachePaths.from_repo(repo, cache_dir_override=cache_dir)
    graph = json.loads((repo / "docs" / "graph.json").read_text(encoding="utf-8"))
    store = IndexStore(paths.index_db)
    try:
        eps = store.get_entrypoint_records()
    finally:
        store.close()
    return eps, graph


def test_micronaut_controller_and_auth_annotations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "pom.xml",
        "<project><dependencies>"
        "<dependency><groupId>io.micronaut</groupId>"
        "<artifactId>micronaut-http-server-netty</artifactId></dependency>"
        "<dependency><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-web</artifactId></dependency>"
        "</dependencies></project>\n",
    )
    _write(
        repo / "src" / "main" / "java" / "com" / "example" / "UserController.java",
        """package com.example;

import io.micronaut.http.annotation.*;
import io.micronaut.security.annotation.Secured;

@Controller("/users")
@Secured("IS_AUTHENTICATED")
public class UserController {
    @Get("/{id}")
    public String getUser(String id) {
        return id;
    }

    @Post(value = "/items")
    @RolesAllowed({"ADMIN", "EDITOR"})
    public String createItem() {
        return "ok";
    }

    @io.micronaut.http.annotation.Delete("/items/{id}")
    public String deleteItem(String id) {
        return id;
    }
}
""",
    )
    _write(
        repo / "src" / "main" / "java" / "com" / "example" / "SpringController.java",
        """package com.example;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller("/spring")
public class SpringController {
    @GetMapping("/ping")
    public String ping() {
        return "pong";
    }

    @Get("/not-micronaut")
    public String notMicronaut() {
        return "no";
    }
}
""",
    )

    eps, _graph = _index_entrypoints(repo, cache)
    micronaut_eps = [e for e in eps if e.get("rule_id") == "builtin:routes.micronaut"]
    by_route = {(e["method"], e["route_or_trigger"]): e for e in micronaut_eps}

    assert ("GET", "/users/{id}") in by_route
    assert ("POST", "/users/items") in by_route
    assert ("DELETE", "/users/items/{id}") in by_route
    assert len(by_route) == 3

    assert json.loads(by_route[("GET", "/users/{id}")]["auth_symbols_json"]) == ["Secured"]
    assert json.loads(by_route[("POST", "/users/items")]["auth_symbols_json"]) == [
        "Secured",
        "RolesAllowed",
    ]
    assert all("/spring" not in e["route_or_trigger"] for e in micronaut_eps)
    assert all("/not-micronaut" not in e["route_or_trigger"] for e in eps)


def test_rocket_attribute_macros_and_mount_prefix(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "Cargo.toml",
        '[package]\nname = "demo-rocket"\nversion = "0.1.0"\n\n'
        '[dependencies]\nrocket = "0.5"\nactix-web = "4"\naxum = "0.7"\n',
    )
    _write(
        repo / "src" / "main.rs",
        """use rocket::{get, post, route, routes};

#[get("/users/<id>")]
fn get_user(id: u64) -> String {
    id.to_string()
}

#[post("/items", data = "<item>")]
fn create_item(item: String) -> String {
    item
}

#[route(PATCH, uri = "/items/<id>")]
fn patch_item(id: u64) -> String {
    id.to_string()
}

#[get("/standalone")]
fn standalone() -> &'static str {
    "ok"
}

#[rocket::delete("/items/<id>")]
fn delete_item(id: u64) -> String {
    id.to_string()
}

mod users {
    use rocket::get;

    #[get("/list")]
    pub fn list() -> &'static str {
        "users"
    }
}

mod items {
    use rocket::get;

    #[get("/list")]
    pub fn list() -> &'static str {
        "items"
    }
}

fn rocket() {
    rocket::build()
        .mount("/api", routes![get_user, create_item, patch_item, delete_item])
        .mount("/users", rocket::routes![users::list])
        .mount("/items", routes![items::list]);
}
""",
    )
    _write(
        repo / "src" / "other.rs",
        """use actix_web::{get, web};
use axum::Router;

#[get("/actix-only")]
async fn actix_ep() -> &'static str {
    "actix"
}

fn axum_app() -> Router {
    Router::new()
}
""",
    )

    eps, graph = _index_entrypoints(repo, cache)
    rocket_eps = [e for e in eps if e.get("rule_id") == "builtin:routes.rocket"]
    by_route = {(e["method"], e["route_or_trigger"]): e for e in rocket_eps}

    assert set(by_route) == {
        ("GET", "/api/users/<id>"),
        ("POST", "/api/items"),
        ("PATCH", "/api/items/<id>"),
        ("DELETE", "/api/items/<id>"),
        ("GET", "/standalone"),
        ("GET", "/users/list"),
        ("GET", "/items/list"),
    }
    main_http_routes = {
        (e["method"], e["route_or_trigger"])
        for e in eps
        if e["kind"] == "http" and e["file_path"] == "src/main.rs"
    }
    assert main_http_routes == set(by_route)
    assert by_route[("GET", "/api/users/<id>")]["symbol_fqname"].endswith(".get_user")
    assert by_route[("GET", "/users/list")]["symbol_fqname"].endswith(".users.list")
    assert by_route[("GET", "/items/list")]["symbol_fqname"].endswith(".items.list")
    assert all("/actix-only" not in e["route_or_trigger"] for e in rocket_eps)
    assert any(
        e["method"] == "GET" and e["route_or_trigger"] == "/actix-only" and e["rule_id"] is None
        for e in eps
    )

    diags = {d["framework"]: d for d in graph.get("coverage_diagnostics", [])}
    assert "rocket" not in diags  # routes extracted, so no no-routes/unsupported diagnostic


def test_javalin_and_httprouter_fluent_packs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache = tmp_path / "cache"
    _write(
        repo / "build.gradle.kts",
        'dependencies {\n    implementation("io.javalin:javalin:5.6.0")\n}\n',
    )
    _write(
        repo / "src" / "main" / "java" / "com" / "example" / "App.java",
        """package com.example;

import io.javalin.Javalin;

public class App {
    public static void listUsers() {}
    public static void createItem() {}

    public static void main(String[] args) {
        Javalin app = Javalin.create()
            .get("/users/{id}", App::listUsers)
            .post("/items", App::createItem);
    }
}
""",
    )
    _write(
        repo / "go.mod",
        "module example.com/svc\n\nrequire github.com/julienschmidt/httprouter v1.3.0\n",
    )
    _write(
        repo / "main.go",
        """package main

import (
    "net/http"
    "github.com/julienschmidt/httprouter"
)

func getUser(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {}
func createOrder(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {}
func stdHandler(w http.ResponseWriter, r *http.Request) {}

func main() {
    router := httprouter.New()
    router.GET("/users/:id", getUser)
    router.Handle("POST", "/orders", createOrder)
    router.Handler("DELETE", "/orders/:id", http.HandlerFunc(stdHandler))
    router.HandlerFunc("PUT", "/orders/:id", stdHandler)
}
""",
    )

    eps, _graph = _index_entrypoints(repo, cache)
    javalin_eps = {
        (e["method"], e["route_or_trigger"]): e
        for e in eps
        if e.get("rule_id") == "builtin:routes.javalin"
    }
    assert set(javalin_eps) == {("GET", "/users/{id}"), ("POST", "/items")}
    assert javalin_eps[("GET", "/users/{id}")]["symbol_fqname"].endswith(".listUsers")
    assert javalin_eps[("POST", "/items")]["symbol_fqname"].endswith(".createItem")

    hr_eps = {
        (e["method"], e["route_or_trigger"]): e
        for e in eps
        if e.get("rule_id") == "builtin:routes.httprouter"
    }
    assert set(hr_eps) == {
        ("GET", "/users/:id"),
        ("POST", "/orders"),
        ("DELETE", "/orders/:id"),
        ("PUT", "/orders/:id"),
    }
    assert hr_eps[("GET", "/users/:id")]["symbol_fqname"].endswith(".getUser")
    assert hr_eps[("POST", "/orders")]["symbol_fqname"].endswith(".createOrder")
    assert hr_eps[("PUT", "/orders/:id")]["symbol_fqname"].endswith(".stdHandler")


def test_framework_detect_marks_new_packs_supported(tmp_path: Path) -> None:
    _write(
        tmp_path / "pom.xml",
        "<project><dependencies>"
        "<dependency><groupId>io.micronaut</groupId>"
        "<artifactId>micronaut-http-server-netty</artifactId></dependency>"
        "<dependency><groupId>io.javalin</groupId>"
        "<artifactId>javalin</artifactId></dependency>"
        "</dependencies></project>\n",
    )
    _write(
        tmp_path / "Cargo.toml",
        '[package]\nname = "svc"\nversion = "0.1.0"\n\n[dependencies]\nrocket = "0.5"\n',
    )
    _write(
        tmp_path / "go.mod",
        "module example.com/svc\n\nrequire github.com/julienschmidt/httprouter v1.3.0\n",
    )
    files = [
        {"path": "src/Main.java", "language": "java", "unit_id": "java:svc", "ecosystem": "maven"},
        {"path": "src/main.rs", "language": "rust", "unit_id": "rust:svc", "ecosystem": "cargo"},
        {"path": "main.go", "language": "go", "unit_id": "go:svc", "ecosystem": "go"},
    ]
    diags = detect_framework_coverage(tmp_path, files, entrypoint_rows=[])
    by_fw = {d["framework"]: d for d in diags}
    for fw in ("micronaut", "javalin", "rocket", "httprouter"):
        assert fw in by_fw
        assert by_fw[fw]["reason"] == "framework_detected_no_routes"
