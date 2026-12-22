"""Tests for PR-W4-2b: Vert.x Web (Java) HTTP route extractor & catalog promotion."""

from __future__ import annotations

from pathlib import Path

from arch_indexer.core.framework_detect import _FRAMEWORK_CATALOG, detect_framework_coverage
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin


def _index_java(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    paths: list[Path] = []
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    unit = IndexUnit(
        unit_id="java:root",
        name="root",
        language="java",
        root_dir=tmp_path,
        files=paths,
    )
    return JavaPlugin().index_unit_tier2(unit).entrypoints


def _http_routes(entrypoints: list[dict]) -> list[dict]:
    return [ep for ep in entrypoints if ep["kind"] == "http"]


def test_vertx_basic_get_and_this_method_ref(tmp_path: Path) -> None:
    """Prove red on base: Router.router(vertx).get(...).handler(this::listFiles) emits routes."""
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/FileVerticle.java": """
package com.example;

import io.vertx.core.Vertx;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;

public class FileVerticle {
    public Router createRouter(Vertx vertx) {
        Router router = Router.router(vertx);
        router.get("/api/files").handler(this::listFiles);
        return router;
    }

    private void listFiles(RoutingContext ctx) {}
}
"""
        },
    )
    routes = _http_routes(eps)
    assert len(routes) == 1
    r = routes[0]
    assert r["method"] == "GET"
    assert r["route_or_trigger"] == "/api/files"
    assert r["name"] == "listFiles"
    assert r["symbol_fqname"] == "com.example.FileVerticle.listFiles"


def test_vertx_fluent_chain_methods_and_const_eval(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/ApiRouter.java": """
package com.example;

import io.vertx.core.Vertx;
import io.vertx.core.http.HttpMethod;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;

public class ApiRouter {
    private static final String BASE = "/v1";

    public void configure(Vertx vertx) {
        Router router = Router.router(vertx);
        router.post(BASE + "/items")
            .consumes("application/json")
            .produces("application/json")
            .handler(this::createItem)
            .failureHandler(this::onError);

        router.route(HttpMethod.DELETE, BASE + "/items/:id")
            .blockingHandler(this::deleteItem);

        router.route()
            .handler(this::globalFilter);
    }

    private void createItem(RoutingContext ctx) {}
    private void deleteItem(RoutingContext ctx) {}
    private void onError(RoutingContext ctx) {}
    private void globalFilter(RoutingContext ctx) {}
}
"""
        },
    )
    routes = _http_routes(eps)
    got = {(r["method"], r["route_or_trigger"], r["symbol_fqname"]) for r in routes}
    assert got == {
        ("POST", "/v1/items", "com.example.ApiRouter.createItem"),
        ("DELETE", "/v1/items/:id", "com.example.ApiRouter.deleteItem"),
    }


def test_vertx_subrouter_and_mount_subrouter_prefix_joining(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/App.java": """
package com.example;

import io.vertx.core.Vertx;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;

public class App {
    public Router build(Vertx vertx) {
        Router mainRouter = Router.router(vertx);
        mainRouter.get("/health").handler(this::health);

        Router apiSub = Router.router(vertx);
        apiSub.get("/files").handler(this::listFiles);
        mainRouter.route("/api/*").subRouter(apiSub);

        mainRouter.mountSubRouter("/legacy", legacyRouter(vertx));
        return mainRouter;
    }

    private Router legacyRouter(Vertx vertx) {
        Router sub = Router.router(vertx);
        sub.post("/upload").handler(this::upload);
        return sub;
    }

    private void health(RoutingContext ctx) {}
    private void listFiles(RoutingContext ctx) {}
    private void upload(RoutingContext ctx) {}
}
"""
        },
    )
    routes = _http_routes(eps)
    got = {(r["method"], r["route_or_trigger"], r["symbol_fqname"]) for r in routes}
    assert got == {
        ("GET", "/health", "com.example.App.health"),
        ("GET", "/api/files", "com.example.App.listFiles"),
        ("POST", "/legacy/upload", "com.example.App.upload"),
    }


def test_vertx_handler_fqname_resolution_field_class_and_lambda(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/FileHandler.java": """
package com.example;

import io.vertx.ext.web.RoutingContext;

public class FileHandler {
    public void getFile(RoutingContext ctx) {}
    public static void staticPing(RoutingContext ctx) {}
}
""",
            "src/main/java/com/example/MainRouter.java": """
package com.example;

import io.vertx.core.Vertx;
import io.vertx.ext.web.Router;

public class MainRouter {
    private final FileHandler fileHandler = new FileHandler();

    public void setup(Vertx vertx) {
        Router router = Router.router(vertx);
        router.get("/files/:id").handler(fileHandler::getFile);
        router.get("/ping").handler(FileHandler::staticPing);
        router.put("/inline").handler(ctx -> {
            fileHandler.getFile(ctx);
        });
    }
}
""",
        },
    )
    routes = _http_routes(eps)
    by_path = {r["route_or_trigger"]: r for r in routes}
    assert by_path["/files/:id"]["symbol_fqname"] == "com.example.FileHandler.getFile"
    assert by_path["/ping"]["symbol_fqname"] == "com.example.FileHandler.staticPing"
    inline_route = by_path["/inline"]
    assert inline_route["method"] == "PUT"
    assert inline_route["symbol_fqname"].startswith("com.example.MainRouter.setup#L")
    assert inline_route["block_end_line"] is not None
    assert inline_route["block_end_line"] >= inline_route["line"]


def test_vertx_negative_map_get_without_vertx_import(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/PlainMap.java": """
package com.example;

import java.util.HashMap;
import java.util.Map;

public class PlainMap {
    public String lookup() {
        Map<String, String> map = new HashMap<>();
        return map.get("/key");
    }
}
"""
        },
    )
    assert _http_routes(eps) == []


def test_vertx_framework_detect_supported_true(tmp_path: Path) -> None:
    assert _FRAMEWORK_CATALOG["maven"]["vertx-web"] == ("vertx-web", True)

    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>io.vertx</groupId><artifactId>vertx-web</artifactId>"
        "</dependency></dependencies></project>\n",
        encoding="utf-8",
    )
    files = [
        {
            "path": "src/main/java/App.java",
            "language": "java",
            "unit_id": "java:svc",
            "ecosystem": "maven",
        }
    ]
    diags = detect_framework_coverage(tmp_path, files, entrypoint_rows=[])
    by_fw = {d["framework"]: d for d in diags}
    assert "vertx-web" in by_fw
    assert by_fw["vertx-web"]["reason"] == "framework_detected_no_routes"
