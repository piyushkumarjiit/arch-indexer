"""Tests for PR-W4-10b: Java Spring multi-path/multi-method, Gateway YAML, WebFlux & inheritance."""

from __future__ import annotations

import json
from pathlib import Path

from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.infra_scanner import InfraScanner
from arch_indexer.plugins.java_plugin import JavaPlugin


def _index_java(
    tmp_path: Path, files: dict[str, str], *, include_tests: bool = False
) -> list[dict]:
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
    res = JavaPlugin().index_unit_tier2(unit, include_tests=include_tests)
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def _index_infra(
    tmp_path: Path, files: dict[str, str], *, include_tests: bool = False
) -> list[dict]:
    paths: list[Path] = []
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        paths.append(path)
    unit = IndexUnit(
        unit_id="infra:root",
        name="root",
        language="infra",
        root_dir=tmp_path,
        files=paths,
    )
    res = InfraScanner().index_unit_tier2(unit, include_tests=include_tests)
    return [ep for ep in res.entrypoints if ep["kind"] == "http"]


def test_request_mapping_multi_method_splits_into_individual_routes(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/FallbackController.java": """
package com.example;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FallbackController {
    @RequestMapping(value = "/fallback", method = {RequestMethod.GET, RequestMethod.POST})
    public String fallback() {
        return "fallback";
    }

    @RequestMapping("/ping")
    public String ping() {
        return "pong";
    }
}
""",
        },
    )
    got = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps}
    assert ("GET", "/fallback", "com.example.FallbackController.fallback") in got
    assert ("POST", "/fallback", "com.example.FallbackController.fallback") in got
    assert ("ALL", "/ping", "com.example.FallbackController.ping") in got
    assert all("," not in ep["method"] for ep in eps)


def test_multi_path_array_annotations_and_cartesian_product(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/ItemController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping({"/api/v1/items", "/api/v2/items"})
public class ItemController {
    @GetMapping({"/a", "/b"})
    public void listBoth() {}

    @RequestMapping(path = {"/c", "/d"}, method = {RequestMethod.PUT, RequestMethod.PATCH})
    public void updateBoth() {}
}
""",
        },
    )
    got = {(ep["method"], ep["route_or_trigger"]) for ep in eps}
    expected = {
        ("GET", "/api/v1/items/a"),
        ("GET", "/api/v1/items/b"),
        ("GET", "/api/v2/items/a"),
        ("GET", "/api/v2/items/b"),
        ("PUT", "/api/v1/items/c"),
        ("PATCH", "/api/v1/items/c"),
        ("PUT", "/api/v1/items/d"),
        ("PATCH", "/api/v1/items/d"),
        ("PUT", "/api/v2/items/c"),
        ("PATCH", "/api/v2/items/c"),
        ("PUT", "/api/v2/items/d"),
        ("PATCH", "/api/v2/items/d"),
    }
    assert got == expected


def test_spring_cloud_gateway_yaml_emits_http_entrypoints(tmp_path: Path) -> None:
    eps = _index_infra(
        tmp_path,
        {
            "spring-petclinic-api-gateway/src/main/resources/application.yml": """
server:
  servlet:
    context-path: /gateway
spring:
  cloud:
    gateway:
      routes:
        - id: vets-service
          uri: lb://vets-service
          predicates:
            - Path=/api/vet/**
          filters:
            - StripPrefix=2
        - id: visits-service
          uri: lb://visits-service
          predicates:
            - name: Path
              args:
                pattern: /api/visit/**, /api/visits/**
      mvc:
        routes:
          - id: customers-service
            uri: lb://customers-service
            predicates:
              - Path=/api/customer/**
""",
            "spring-petclinic-api-gateway/src/test/resources/application.yml": """
spring:
  cloud:
    gateway:
      routes:
        - id: test-only-route
          uri: lb://test-service
          predicates:
            - Path=/api/test-only/**
""",
        },
    )
    got = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps}
    assert got == {
        ("ANY", "/api/vet/**", "spring.cloud.gateway.route:vets-service"),
        ("ANY", "/api/visit/**", "spring.cloud.gateway.route:visits-service"),
        ("ANY", "/api/visits/**", "spring.cloud.gateway.route:visits-service"),
        ("ANY", "/api/customer/**", "spring.cloud.gateway.route:customers-service"),
    }
    # Negative: context-path alone and test YAML must not emit http entrypoints
    assert all("/gateway" not in ep["route_or_trigger"] for ep in eps)
    assert all("/api/test-only/**" not in ep["route_or_trigger"] for ep in eps)


def test_webflux_router_functions_positive_and_negative(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/GatewayApp.java": """
package com.example;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;
import static org.springframework.web.reactive.function.server.RequestPredicates.GET;
import static org.springframework.web.reactive.function.server.RequestPredicates.POST;
import static org.springframework.web.reactive.function.server.RequestPredicates.accept;

@Configuration
public class GatewayApp {
    @Bean
    public RouterFunction<ServerResponse> routerFunction() {
        return RouterFunctions.route(
                RequestPredicates.GET("/").and(accept(MediaType.TEXT_HTML)),
                req -> ServerResponse.ok().build())
            .andRoute(POST("/submit"), req -> ServerResponse.ok().build());
    }

    @Bean
    public RouterFunction<ServerResponse> builderRoutes() {
        return RouterFunctions.route()
            .GET("/v1/items", req -> ServerResponse.ok().build())
            .DELETE("/v1/items/{id}", req -> ServerResponse.noContent().build())
            .build();
    }
}
""",
            "src/main/java/com/example/UnrelatedRouter.java": """
package com.example;

public class UnrelatedRouter {
    public void configure() {
        RouterFunctions.route(GET("/not-webflux"), null);
    }
}
""",
        },
    )
    got = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps}
    assert ("GET", "/", "com.example.GatewayApp.routerFunction") in got
    assert ("POST", "/submit", "com.example.GatewayApp.routerFunction") in got
    assert ("GET", "/v1/items", "com.example.GatewayApp.builderRoutes") in got
    assert ("DELETE", "/v1/items/{id}", "com.example.GatewayApp.builderRoutes") in got
    assert all(ep["route_or_trigger"] != "/not-webflux" for ep in eps)


def test_inherited_controller_request_mapping_base_path(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/BaseController.java": """
package com.example;

import org.springframework.web.bind.annotation.RequestMapping;

@RequestMapping("/api/v1")
public abstract class BaseController {
}
""",
            "src/main/java/com/example/ChildController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ChildController extends BaseController {
    @GetMapping("/orders")
    public void listOrders() {}
}
""",
            "src/main/java/com/example/OverrideController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v2")
public class OverrideController extends BaseController {
    @GetMapping("/orders")
    public void listOrdersV2() {}
}
""",
        },
    )
    got = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps}
    assert got == {
        ("GET", "/api/v1/orders", "com.example.ChildController.listOrders"),
        ("GET", "/api/v2/orders", "com.example.OverrideController.listOrdersV2"),
    }


def test_empty_string_paths_preserved_and_equivalent_routes_deduplicated(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/BaseController.java": """
package com.example;

import org.springframework.web.bind.annotation.RequestMapping;

@RequestMapping("/api/v1")
public abstract class BaseController {
}
""",
            "src/main/java/com/example/ItemController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping({"", "/v1"})
public class ItemController {
    @GetMapping({"", "/list"})
    public void listItems() {}

    @GetMapping({"", "/"})
    public void rootAlias() {}

    @GetMapping({"/a", "/a/"})
    public void trailingSlashAlias() {}
}
""",
            "src/main/java/com/example/RootOverrideController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("")
public class RootOverrideController extends BaseController {
    @GetMapping("/health")
    public void health() {}
}
""",
        },
    )
    pairs = [(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps]
    assert len(pairs) == len(set(pairs))
    assert set(pairs) == {
        ("GET", "/", "com.example.ItemController.listItems"),
        ("GET", "/list", "com.example.ItemController.listItems"),
        ("GET", "/v1", "com.example.ItemController.listItems"),
        ("GET", "/v1/list", "com.example.ItemController.listItems"),
        ("GET", "/", "com.example.ItemController.rootAlias"),
        ("GET", "/v1", "com.example.ItemController.rootAlias"),
        ("GET", "/a", "com.example.ItemController.trailingSlashAlias"),
        ("GET", "/v1/a", "com.example.ItemController.trailingSlashAlias"),
        ("GET", "/health", "com.example.RootOverrideController.health"),
    }


def test_spring_cloud_gateway_dict_path_predicate_skips_flags_and_handles_lists(
    tmp_path: Path,
) -> None:
    yml = tmp_path / "gateway/src/main/resources/application.yml"
    yml.parent.mkdir(parents=True, exist_ok=True)
    yml.write_text(
        """
spring:
  cloud:
    gateway:
      routes:
        - id: vets-service
          uri: lb://vets-service
          predicates:
            - name: Path
              args:
                patterns:
                  - /api/vet/**
                  - /api/vets/**
                matchTrailingSlash: false
        - id: owners-service
          uri: lb://owners-service
          predicates:
            - name: Path
              args:
                patterns: /api/owner/**
                matchOptionalTrailingSeparator: true
""",
        encoding="utf-8",
    )
    unit = IndexUnit(
        unit_id="infra:root",
        name="root",
        language="infra",
        root_dir=tmp_path,
        files=[yml],
    )
    res = InfraScanner().index_unit_tier2(unit, include_tests=False)
    http_eps = [ep for ep in res.entrypoints if ep["kind"] == "http"]
    got_eps = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in http_eps}
    assert got_eps == {
        ("ANY", "/api/vet/**", "spring.cloud.gateway.route:vets-service"),
        ("ANY", "/api/vets/**", "spring.cloud.gateway.route:vets-service"),
        ("ANY", "/api/owner/**", "spring.cloud.gateway.route:owners-service"),
    }
    gw_prefixes = {
        json.loads(a["summary_json"])["prefix"]
        for a in res.infra_artifacts
        if a.get("kind") == "gateway_route"
    }
    assert gw_prefixes == {"/api/vet", "/api/vets", "/api/owner"}


def test_inherited_controller_multiline_generic_and_nested_superclass(tmp_path: Path) -> None:
    eps = _index_java(
        tmp_path,
        {
            "src/main/java/com/example/GenericBaseController.java": """
package com.example;

import org.springframework.web.bind.annotation.RequestMapping;

@RequestMapping("/api/generic")
public abstract class GenericBaseController<T, ID> {
}
""",
            "src/main/java/com/example/OrderController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderController extends GenericBaseController<
    String,
    Long
> {
    @GetMapping("/orders")
    public void listOrders() {}
}
""",
            "src/main/java/com/example/Outer.java": """
package com.example;

import org.springframework.web.bind.annotation.RequestMapping;

public class Outer {
    @RequestMapping("/api/nested")
    public abstract static class BaseController {
    }
}
""",
            "src/main/java/com/example/NestedChildController.java": """
package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class NestedChildController extends Outer.BaseController {
    @GetMapping("/items")
    public void listItems() {}
}
""",
            "src/main/java/com/other/ImportedOuter.java": """
package com.other;

import org.springframework.web.bind.annotation.RequestMapping;

public class ImportedOuter {
    @RequestMapping("/api/imported")
    public abstract static class BaseController {
    }
}
""",
            "src/main/java/com/example/ImportedNestedChildController.java": """
package com.example;

import com.other.ImportedOuter;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ImportedNestedChildController extends ImportedOuter.BaseController {
    @GetMapping("/entries")
    public void listEntries() {}
}
""",
        },
    )
    got = {(ep["method"], ep["route_or_trigger"], ep["symbol_fqname"]) for ep in eps}
    assert got == {
        ("GET", "/api/generic/orders", "com.example.OrderController.listOrders"),
        ("GET", "/api/nested/items", "com.example.NestedChildController.listItems"),
        ("GET", "/api/imported/entries", "com.example.ImportedNestedChildController.listEntries"),
    }
